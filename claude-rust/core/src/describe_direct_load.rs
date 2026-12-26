//! File: claude-rust/core/src/describe_direct_load.rs
//!
//! Purpose: the question before the direct-load setting of the runtime is replaced (Chat, "Model files", and Runtime,
//! "Load other model formats directly"). It lists every value that changes with the value in force beside it, each
//! model folder that is added or removed, and says when a check of the model files is switched off.
//! Inputs: the call the shell will send (values from the window, UNTRUSTED) and the setting in force as the runtime
//! answered it, or nothing when it could not be read.
//! Outputs: an `ApprovalRequest` for `crate::approvals`, and the network folder of a request, which
//! `crate::bridge` refuses before anything is asked.
//! Security:
//!  - CWE-451: what is shown is what happens. The request replaces the whole setting, so a value that it leaves out
//!    counts as the runtime's default and is compared too. Values are compared raw and shown in full, cleaned by
//!    `crate::describe::quote_value`.
//!  - CWE-636 (fail safe): without the setting in force, every value is listed.
//!  - CWE-918: a model folder on another computer (`\\host\share`, `//host/share`) is refused. The runtime refuses it
//!    as well (`DirectLoadSettings::validate` in nexus-runtime).
//!
//! Dependencies: serde_json, crate::describe (quoting), crate::endpoints (the call).

use serde_json::{json, Map, Value};

use crate::describe::{quote_value, ApprovalRequest, FULL};
use crate::endpoints::EndpointCall;

/// The values of the setting except the folders: the key in the request and the name in the window.
const VALUES: [(&str, &str); 7] = [
    ("enabled", "Direct loading"),
    ("transcode", "Precision for re-encoded tensors"),
    ("max_transcoded_mb", "Memory limit for re-encoded tensors"),
    ("ollama", "List Ollama models"),
    ("lmstudio", "List LM Studio models"),
    ("verify_ollama_digest", "Check Ollama files before loading"),
    ("identity", "Model fingerprint"),
];

/// A value of the setting. A key that is missing has the runtime's default (`DirectLoadSettings` in nexus-runtime).
fn value_of(setting: &Map<String, Value>, key: &str) -> Value {
    if let Some(v) = setting.get(key) {
        return v.clone();
    }
    match key {
        "enabled" | "ollama" | "lmstudio" => json!(true),
        "verify_ollama_digest" => json!(false),
        "transcode" => json!("q8_0"),
        "identity" => json!("off"),
        _ => Value::Null,
    }
}

/// The value in words for the dialog.
fn words(key: &str, value: &Value) -> String {
    match value {
        Value::Bool(true) => "on".into(),
        Value::Bool(false) => "off".into(),
        Value::Null if key == "max_transcoded_mb" => "automatic".into(),
        Value::Number(n) if key == "max_transcoded_mb" => format!("{n} MiB"),
        other => quote_value(Some(other), FULL),
    }
}

/// The extra model folders of a setting. A value of another type stays one entry, so that it is shown.
fn folders(setting: &Map<String, Value>) -> Vec<Value> {
    match setting.get("extra_dirs") {
        None | Some(Value::Null) => vec![],
        Some(Value::Array(list)) => list.clone(),
        Some(other) => vec![other.clone()],
    }
}

/// The first model folder of the request that is on another computer, cleaned for a message.
///
/// @returns `None` when there is none. Only the text is looked at; no folder is opened.
pub fn network_folder(call: &EndpointCall) -> Option<String> {
    let list = call.body.as_ref()?.get("extra_dirs")?.as_array()?;
    list.iter()
        // SECURITY: two slashes or backslashes at the start, in any mix, name a computer on Windows (CWE-918).
        .find(|d| {
            let text = d.as_str().unwrap_or("").trim_start();
            text.len() > 1 && text.chars().take(2).all(|c| matches!(c, '/' | '\\'))
        })
        .map(|d| quote_value(Some(d), FULL))
}

/// The question before `runtime.directLoadSet`.
///
/// @param call the call the shell will send. @param current the setting in force (the `settings` object of
/// `GET /v1/nexus/direct-load`), or `None` when it could not be read.
pub fn describe(call: &EndpointCall, current: Option<&Value>) -> ApprovalRequest {
    let empty = Map::new();
    let new = call.body.as_ref().and_then(Value::as_object).unwrap_or(&empty);
    let old = current.and_then(Value::as_object);
    let mut detail = Vec::new();
    for (key, label) in VALUES {
        let to = value_of(new, key);
        match old.map(|o| value_of(o, key)) {
            Some(from) if from == to => {}
            Some(from) => detail.push(format!("{label}: {} (now {})", words(key, &to), words(key, &from))),
            None => detail.push(format!("{label}: {}", words(key, &to))),
        }
    }
    // SECURITY: switching a check of the files off gets its own sentence (NIST SI-7).
    let checks_ollama = |m: &Map<String, Value>| value_of(m, "verify_ollama_digest") == json!(true);
    if !checks_ollama(new) && old.is_none_or(checks_ollama) {
        detail.push("Ollama files will not be compared with their digest before loading.".into());
    }
    let checks_files = |m: &Map<String, Value>| value_of(m, "identity") == json!("verify");
    if !checks_files(new) && old.is_none_or(checks_files) {
        detail.push("GGUF and safetensors files will not be compared with their .sha256 file before loading.".into());
    }
    let (to, from) = (folders(new), old.map(folders).unwrap_or_default());
    let added: Vec<&Value> = to.iter().filter(|d| !from.contains(d)).collect();
    for &d in &added {
        detail.push(format!("New model folder: {}", quote_value(Some(d), FULL)));
    }
    if !added.is_empty() {
        detail.push("Add only folders that nobody else can write to; the runtime opens the models in them.".into());
    }
    for d in from.iter().filter(|d| !to.contains(d)) {
        detail.push(format!("Model folder no longer used: {}", quote_value(Some(d), FULL)));
    }
    if detail.is_empty() && to != from {
        detail.push("The same model folders in another order.".into());
    }
    if old.is_none() {
        detail.insert(0, "The setting in force could not be read, so all new values are listed.".into());
    }
    detail.push(if detail.is_empty() {
        "Nothing changes: these values are in force already.".into()
    } else {
        "This counts from the next model that is loaded. Models that are loaded now stay loaded.".into()
    });
    ApprovalRequest {
        action: "runtime.directLoadSet".into(),
        target: "direct loading".into(),
        title: "Change how the runtime loads model files?".into(),
        detail,
        body: call.to_value(),
        allow_label: Some("Save".into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::endpoints::{resolve_endpoint, Table};

    fn call(body: Value) -> EndpointCall {
        resolve_endpoint(Table::Runtime, Some(&json!("directLoadSet")), Some(&body)).unwrap()
    }

    fn in_force() -> Value {
        json!({
            "enabled": true, "transcode": "q8_0", "max_transcoded_mb": null, "ollama": true, "lmstudio": true,
            "verify_ollama_digest": true, "identity": "verify", "extra_dirs": ["/data/a", "/data/b"]
        })
    }

    /// The switch in the chat window sends the whole setting; only what changes is listed.
    #[test]
    fn one_change_gives_one_line() {
        let mut next = in_force();
        next["enabled"] = json!(false);
        let r = describe(&call(next), Some(&in_force()));
        assert_eq!(r.title, "Change how the runtime loads model files?");
        assert_eq!(
            r.detail,
            [
                "Direct loading: off (now on)",
                "This counts from the next model that is loaded. Models that are loaded now stay loaded.",
            ]
        );
        let same = describe(&call(in_force()), Some(&in_force()));
        assert_eq!(same.detail, ["Nothing changes: these values are in force already."]);
    }

    /// Every changed value, each new folder, and both checks that are switched off.
    #[test]
    fn values_folders_and_checks_are_all_named() {
        let next = json!({
            "enabled": true, "transcode": "f16", "max_transcoded_mb": 8192, "ollama": true, "lmstudio": false,
            "verify_ollama_digest": false, "identity": "off", "extra_dirs": ["/data/b", "D:\\Mod\u{202e}els"]
        });
        let text = describe(&call(next), Some(&in_force())).detail.join("\n");
        for part in [
            "Precision for re-encoded tensors: f16 (now q8_0)",
            "Memory limit for re-encoded tensors: 8192 MiB (now automatic)",
            "List LM Studio models: off (now on)",
            "Check Ollama files before loading: off (now on)",
            "Model fingerprint: off (now verify)",
            "Ollama files will not be compared with their digest",
            "GGUF and safetensors files will not be compared with their .sha256 file",
            "New model folder: D:\\Mod els",
            "Model folder no longer used: /data/a",
        ] {
            assert!(text.contains(part), "{part}\n{text}");
        }
        assert!(!text.contains("List Ollama models"), "{text}");
        assert!(!text.contains("/data/b"), "{text}");
    }

    /// The request replaces the setting, so a value it leaves out goes back to the default, and the question says so.
    #[test]
    fn values_that_are_left_out_count_as_the_default() {
        let text = describe(&call(json!({"enabled": true})), Some(&in_force())).detail.join("\n");
        for part in [
            "Check Ollama files before loading: off (now on)",
            "Model fingerprint: off (now verify)",
            "Model folder no longer used: /data/a",
            "Model folder no longer used: /data/b",
        ] {
            assert!(text.contains(part), "{part}\n{text}");
        }
    }

    /// Without the setting in force nothing is left out.
    #[test]
    fn an_unknown_setting_in_force_lists_every_value() {
        let r = describe(&call(json!({"extra_dirs": ["/data/new"]})), None);
        assert!(r.detail[0].contains("could not be read"), "{:?}", r.detail);
        let text = r.detail.join("\n");
        for (_, label) in VALUES {
            assert!(text.contains(&format!("{label}: ")), "{label}\n{text}");
        }
        assert!(text.contains("New model folder: /data/new"), "{text}");
        assert!(text.contains("Ollama files will not be compared"), "{text}");
    }

    #[test]
    fn network_folders_are_found_by_their_text() {
        for bad in ["\\\\host\\share", "//host/share", " \\/host/share", "\\\\?\\UNC\\host\\share"] {
            let c = call(json!({"extra_dirs": ["/data/a", bad]}));
            assert_eq!(network_folder(&c).as_deref(), Some(bad.trim()), "{bad}");
        }
        for good in ["/data/a", "C:\\models", "D:/models//x", "/"] {
            assert_eq!(network_folder(&call(json!({"extra_dirs": [good]}))), None, "{good}");
        }
        assert_eq!(network_folder(&call(json!({}))), None);
    }
}
