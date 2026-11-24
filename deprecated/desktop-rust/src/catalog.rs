// =============================================================================
// File: deprecated/desktop-rust/src/catalog.rs
// Purpose: Upstream model source registry and pull-plan builder for the Tauri
//          shell — pure-std Rust twin of deprecated/desktop-electron/src/lib/catalog.js.
// Security: Egress hosts use explicit allow-lists; empty refs or unknown target
//           formats fail closed.
// =============================================================================

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

pub const FORMATS: &[&str] = &[
    "gguf",
    "safetensors",
    "pytorch",
    "onnx",
    "numpy",
    "nexus-ternary",
    "nexus-gguf",
    "nxm-v2",
];

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ModelSource {
    pub id: String,
    pub label: String,
    pub status: String,
    pub kind: String,
    pub hosts: Vec<String>,
    pub pull: String,
    pub formats: Vec<String>,
    pub note: String,
    pub browse_url: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PullStep {
    pub step: String,
    pub title: String,
    pub transport: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PullPlan {
    pub source: String,
    #[serde(rename = "ref")]
    pub model_ref: String,
    #[serde(rename = "targetFormat")]
    pub target_format: String,
    pub executable: bool,
    pub steps: Vec<PullStep>,
}

pub fn list_sources() -> Vec<ModelSource> {
    vec![
        ModelSource {
            id: "ollama".to_string(),
            label: "Ollama".to_string(),
            status: "live".to_string(),
            kind: "local-daemon + registry".to_string(),
            hosts: vec!["127.0.0.1".to_string()],
            pull: "local-daemon".to_string(),
            formats: vec!["gguf".to_string()],
            note: "Pulls use the local Ollama daemon (/api/pull); browsing opens ollama.com.".to_string(),
            browse_url: Some("https://ollama.com/library".to_string()),
        },
        ModelSource {
            id: "huggingface".to_string(),
            label: "Hugging Face".to_string(),
            status: "live".to_string(),
            kind: "http api".to_string(),
            hosts: vec![
                "huggingface.co".to_string(),
                "cdn-lfs.huggingface.co".to_string(),
                "cdn-lfs.hf.co".to_string(),
            ],
            pull: "http".to_string(),
            formats: vec!["safetensors".to_string(), "gguf".to_string(), "pytorch".to_string()],
            note: "Search uses the public /api/models endpoint; downloads go to the model cache.".to_string(),
            browse_url: Some("https://huggingface.co/models".to_string()),
        },
        ModelSource {
            id: "mamba".to_string(),
            label: "Mamba / SSM".to_string(),
            status: "experimental".to_string(),
            kind: "http api (filtered)".to_string(),
            hosts: vec![
                "huggingface.co".to_string(),
                "cdn-lfs.huggingface.co".to_string(),
                "cdn-lfs.hf.co".to_string(),
            ],
            pull: "http".to_string(),
            formats: vec!["safetensors".to_string()],
            note: "Hugging Face models tagged mamba/ssm.".to_string(),
            browse_url: Some("https://huggingface.co/models?search=mamba".to_string()),
        },
        ModelSource {
            id: "ternary".to_string(),
            label: "NEXUS ternary registry".to_string(),
            status: "planned".to_string(),
            kind: "registry (not deployed)".to_string(),
            hosts: vec![],
            pull: "none".to_string(),
            formats: vec!["nexus-ternary".to_string()],
            note: "Local .nexus and .nxm files are discoverable today; a public registry is not deployed yet.".to_string(),
            browse_url: None,
        },
    ]
}

pub fn get_source(source_id: &str) -> Result<ModelSource, String> {
    list_sources()
        .into_iter()
        .find(|s| s.id == source_id)
        .ok_or_else(|| format!("Unknown model source: {source_id}"))
}

pub fn assert_host_allowed(source_id: &str, url: &str) -> Result<(), String> {
    let source = get_source(source_id)?;
    let without_scheme = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"))
        .ok_or_else(|| format!("Malformed URL scheme for source {source_id}"))?;
    let authority = without_scheme.split(['/', '?', '#']).next().unwrap_or("");
    if authority.contains('@') {
        return Err(format!("Userinfo rejected in URL for source {source_id}"));
    }
    let host = authority.split(':').next().unwrap_or("").to_ascii_lowercase();
    if !source.hosts.iter().any(|h| h.eq_ignore_ascii_case(&host)) {
        return Err(format!("Host {host} is not allow-listed for source {source_id}"));
    }
    Ok(())
}

pub fn build_pull_plan(
    source_id: &str,
    model_ref: &str,
    target_format: Option<&str>,
) -> Result<PullPlan, String> {
    let source = get_source(source_id)?;
    let target = target_format.unwrap_or("nexus-ternary").trim();
    if !FORMATS.contains(&target) {
        return Err(format!("Unknown target format: {target}"));
    }
    let trimmed_ref = model_ref.trim();
    if trimmed_ref.is_empty() {
        return Err("A model reference is required".to_string());
    }

    let mut steps = Vec::new();
    match source.pull.as_str() {
        "local-daemon" => steps.push(PullStep {
            step: "pull".to_string(),
            title: format!("Pull {trimmed_ref} via Ollama"),
            transport: "POST http://127.0.0.1:11434/api/pull".to_string(),
            host: None,
        }),
        "http" => steps.push(PullStep {
            step: "pull".to_string(),
            title: format!("Download {trimmed_ref}"),
            transport: "https".to_string(),
            host: Some("huggingface.co".to_string()),
        }),
        _ => steps.push(PullStep {
            step: "blocked".to_string(),
            title: format!("{} has no pull transport", source.label),
            transport: "none".to_string(),
            host: None,
        }),
    }

    steps.push(PullStep {
        step: "inspect".to_string(),
        title: "Inspect the container (IR header, tensors, topology)".to_string(),
        transport: "local fs".to_string(),
        host: None,
    });
    if target != "nexus-ternary" || source.status != "planned" {
        steps.push(PullStep {
            step: "convert".to_string(),
            title: format!("Convert to {target}"),
            transport: "local cpu".to_string(),
            host: None,
        });
    }
    steps.push(PullStep {
        step: "register".to_string(),
        title: "Register in the model registry".to_string(),
        transport: "local fs".to_string(),
        host: None,
    });
    steps.push(PullStep {
        step: "serve".to_string(),
        title: "Serve through nexus-proxy (/v1/chat/completions)".to_string(),
        transport: "loopback".to_string(),
        host: None,
    });

    Ok(PullPlan {
        source: source_id.to_string(),
        model_ref: trimmed_ref.to_string(),
        target_format: target.to_string(),
        executable: source.pull != "none",
        steps,
    })
}

pub fn sources_as_json() -> Value {
    json!(list_sources())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lists_honest_sources_and_blocks_disallowed_hosts() {
        let sources = list_sources();
        assert_eq!(sources.len(), 4);
        assert!(assert_host_allowed("huggingface", "https://huggingface.co/Qwen/Qwen2.5-7B").is_ok());
        assert!(assert_host_allowed("huggingface", "https://evil.example/model").is_err());
        assert!(assert_host_allowed("huggingface", "https://user@huggingface.co/model").is_err());
    }

    #[test]
    fn builds_pull_plans_including_nexus_gguf_and_nxm_v2() {
        let p1 = build_pull_plan("huggingface", "Qwen/Qwen2.5-7B-GGUF", Some("nexus-gguf")).unwrap();
        assert!(p1.executable);
        assert_eq!(p1.steps.len(), 5);

        let p2 = build_pull_plan("ollama", "llama3.2:3b", Some("nxm-v2")).unwrap();
        assert_eq!(p2.target_format, "nxm-v2");
        assert!(p2.steps[0].transport.contains("127.0.0.1:11434"));

        assert!(build_pull_plan("ternary", "local", None).map(|p| !p.executable).unwrap());
        assert!(build_pull_plan("huggingface", "   ", None).is_err());
        assert!(build_pull_plan("huggingface", "m", Some("zip")).is_err());
    }
}
