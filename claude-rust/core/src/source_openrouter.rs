//! File: claude-rust/core/src/source_openrouter.rs
//! Purpose: the Cloud tab of Discover (plan NTI-125): OpenRouter's public model catalog
//!          (`openrouter.ai/api/v1/models`, no key needed) as searchable rows with context length, price per million
//!          tokens, input/output kinds, tool and reasoning support, and, for open-weight models, the Hugging Face
//!          repository to download instead. Cloud models are used through a Connection (crate::connections), which
//!          the window prefills; nothing here sends a key or a prompt.
//! Inputs: the catalog answer (untrusted JSON); search words and filters from the window (checked by crate::hub).
//! Outputs: Discover rows (source `cloud`).
//! Security:
//!  - Only the one fixed catalog address is ever requested (no parameters from the window reach a URL, CWE-918).
//!  - Model ids are allow-listed before they are shown or prefilled (CWE-20); Hugging Face ids pass the Hub's
//!    repository pattern before they become a download link (CWE-22); texts are capped and control characters
//!    dropped (CWE-400, CWE-116); prices must be finite and not negative.
//!
//! Dependencies: crate::hub (RepoId, Capability, MAX_RESULTS), serde_json.

use serde_json::{json, Value};

use crate::hub::{Capability, RepoId, MAX_RESULTS};

/// The only address requested.
pub const MODELS_URL: &str = "https://openrouter.ai/api/v1/models";
/// The address a Connection uses for chat (prefilled in the window).
pub const API_BASE: &str = "https://openrouter.ai/api/v1";
/// Key name the Connections preset uses (lib/providerCatalog.ts).
pub const KEY_NAME: &str = "OPENROUTER_API_KEY";
/// Largest catalog answer read.
pub const MAX_ANSWER_BYTES: usize = 16 << 20;
/// Models read from one answer.
const MAX_MODELS: usize = 5000;

/// OpenRouter model ids: `vendor/model[:variant]`, lower-case letters, digits, `.`, `_`, `-`, `~`.
pub fn check_id(id: &str) -> Option<&str> {
    let ok = (3..=120).contains(&id.len())
        && id.matches('/').count() == 1
        && !id.starts_with(['/', '.', '-'])
        && !id.contains("..")
        && id.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'/' | b'.' | b'_' | b'-' | b':' | b'~')
        });
    ok.then_some(id)
}

fn cut(v: Option<&Value>, max: usize) -> String {
    v.and_then(Value::as_str)
        .unwrap_or("")
        .chars()
        .filter(|c| !c.is_control())
        .take(max)
        .collect()
}

/// Price per million tokens from OpenRouter's per-token decimal string; None when absent, variable (negative) or
/// not a finite number.
fn per_million(v: Option<&Value>) -> Option<f64> {
    let p: f64 = v?.as_str()?.trim().parse().ok()?;
    (p.is_finite() && p >= 0.0).then(|| (p * 1e6 * 1e4).round() / 1e4)
}

fn strings(v: Option<&Value>, max: usize) -> Vec<String> {
    v.and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .take(max)
                .filter_map(Value::as_str)
                .filter(|s| s.len() <= 40 && s.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-')))
                .map(String::from)
                .collect()
        })
        .unwrap_or_default()
}

/// Reads the catalog into rows; models with a bad id are left out.
pub fn normalize(answer: &Value) -> Vec<Value> {
    let Some(list) = answer.get("data").and_then(Value::as_array) else {
        return vec![];
    };
    list.iter()
        .take(MAX_MODELS)
        .filter_map(|m| {
            let id = check_id(m.get("id")?.as_str()?)?.to_string();
            let arch = m.get("architecture");
            let input = strings(arch.and_then(|a| a.get("input_modalities")), 8);
            let output = strings(arch.and_then(|a| a.get("output_modalities")), 8);
            let params = strings(m.get("supported_parameters"), 64);
            let pricing = m.get("pricing");
            let hf = m
                .get("hugging_face_id")
                .and_then(Value::as_str)
                .and_then(RepoId::parse)
                .map(|r| r.id());
            let open = m.get("is_open_weight").and_then(Value::as_bool).unwrap_or(false) || hf.is_some();
            Some(json!({
                "id": id,
                "source": "cloud",
                "name": cut(m.get("name"), 120),
                "author": id.split('/').next().unwrap_or(""),
                "likes": 0,
                "downloads": 0,
                "updatedAt": "",
                "created": m.get("created").and_then(Value::as_u64).unwrap_or(0),
                "task": "",
                "gated": false,
                "formats": [],
                "license": "",
                "url": format!("https://openrouter.ai/{id}"),
                "params": Value::Null,
                "contextLength": m.get("context_length").and_then(Value::as_u64).filter(|c| *c <= 100_000_000),
                "architecture": "",
                "description": cut(m.get("description"), 300),
                "pricePromptPerM": per_million(pricing.and_then(|p| p.get("prompt"))),
                "priceCompletionPerM": per_million(pricing.and_then(|p| p.get("completion"))),
                "inputs": input,
                "outputs": output,
                "tools": params.iter().any(|p| p == "tools"),
                "reasoning": params.iter().any(|p| p == "reasoning" || p == "include_reasoning"),
                "openWeight": open,
                "hfRepo": hf,
            }))
        })
        .collect()
}

fn has(row: &Value, key: &str, want: &str) -> bool {
    row[key].as_array().is_some_and(|a| a.iter().any(|x| x == want))
}

/// Cloud-only filters besides the shared ones.
#[derive(Clone, Copy, Debug, Default)]
pub struct CloudFilter {
    /// Only models whose weights are published (a local download exists).
    pub open_weight: bool,
    /// Only models that cost nothing per token.
    pub free: bool,
}

/// Filters and sorts the rows: every word in the id, name or description (case ignored), the capability from
/// the model's inputs, outputs and parameters, then [`CloudFilter`]. `sort` "createdAt" = newest first; other
/// sorts keep OpenRouter's order.
pub fn search(rows: Vec<Value>, words: &str, capability: Option<Capability>, f: CloudFilter, sort: &str) -> Vec<Value> {
    let words: Vec<String> = words.split_whitespace().map(str::to_ascii_lowercase).take(16).collect();
    let mut out: Vec<Value> = rows
        .into_iter()
        .filter(|r| {
            let hay = format!("{} {} {}", r["id"], r["name"], r["description"]).to_ascii_lowercase();
            words.iter().all(|w| hay.contains(w.as_str()))
        })
        .filter(|r| match capability {
            None => true,
            Some(Capability::Vision) => has(r, "inputs", "image"),
            Some(Capability::ToolUse) => r["tools"] == true,
            Some(Capability::Reasoning) => r["reasoning"] == true,
            Some(Capability::SpeechToText) => has(r, "inputs", "audio"),
            Some(Capability::TextToSpeech) => has(r, "outputs", "audio"),
            Some(Capability::ImageGen) => has(r, "outputs", "image"),
            Some(Capability::VideoGen) => has(r, "outputs", "video"),
            Some(Capability::Embedding) => has(r, "outputs", "embeddings"),
            Some(Capability::Rerank) => false,
        })
        .filter(|r| !f.open_weight || r["openWeight"] == true)
        .filter(|r| !f.free || (r["pricePromptPerM"] == 0.0 && r["priceCompletionPerM"] == 0.0))
        .collect();
    if sort == "createdAt" {
        out.sort_by_key(|r| std::cmp::Reverse(r["created"].as_u64().unwrap_or(0)));
    }
    out.truncate(MAX_RESULTS);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn answer() -> Value {
        json!({"data": [
            {"id": "openai/gpt-x", "name": "GPT X", "created": 10, "context_length": 1000000,
             "pricing": {"prompt": "0.000008", "completion": "0.00004"},
             "architecture": {"input_modalities": ["text", "image"], "output_modalities": ["text"]},
             "supported_parameters": ["tools", "reasoning"], "hugging_face_id": null},
            {"id": "qwen/qwen3-8b:free", "name": "Qwen3 8B (free)", "created": 20, "context_length": 40960,
             "pricing": {"prompt": "0", "completion": "0"}, "is_open_weight": true, "hugging_face_id": "Qwen/Qwen3-8B",
             "architecture": {"input_modalities": ["text"], "output_modalities": ["text"]}, "supported_parameters": []},
            {"id": "evil/../x", "name": "bad"},
            {"id": "a/b", "name": "variable price", "pricing": {"prompt": "-1", "completion": "nan"},
             "hugging_face_id": "../etc"}
        ]})
    }

    #[test]
    fn nti125_catalog_rows_are_checked() {
        let rows = normalize(&answer());
        assert_eq!(rows.len(), 3, "the bad id is left out");
        assert_eq!(rows[0]["pricePromptPerM"], 8.0);
        assert_eq!(rows[0]["priceCompletionPerM"], 40.0);
        assert_eq!(rows[0]["tools"], true);
        assert_eq!(rows[0]["openWeight"], false);
        assert_eq!(rows[1]["hfRepo"], "Qwen/Qwen3-8B");
        assert_eq!(rows[1]["openWeight"], true);
        assert_eq!(
            rows[2]["pricePromptPerM"],
            Value::Null,
            "variable or bad prices are unknown, not zero"
        );
        assert_eq!(rows[2]["hfRepo"], Value::Null, "a bad Hugging Face id is dropped");
        for bad in [
            "",
            "x",
            "a/b/c",
            "A/b",
            "a/b c",
            "/ab",
            "a/..b",
            "a/b?x=1",
            &format!("a/{}", "b".repeat(200)),
        ] {
            assert!(check_id(bad).is_none(), "{bad}");
        }
        assert!(check_id("meta-llama/llama-3.1-8b-instruct:free").is_some());
    }

    #[test]
    fn nti125_search_filters_and_sort() {
        let rows = normalize(&answer());
        assert_eq!(search(rows.clone(), "qwen", None, CloudFilter::default(), "").len(), 1);
        assert_eq!(
            search(rows.clone(), "", Some(Capability::Vision), CloudFilter::default(), "")[0]["id"],
            "openai/gpt-x"
        );
        assert_eq!(
            search(rows.clone(), "", Some(Capability::ToolUse), CloudFilter::default(), "").len(),
            1
        );
        let open = search(
            rows.clone(),
            "",
            None,
            CloudFilter {
                open_weight: true,
                free: false,
            },
            "",
        );
        assert_eq!(open.len(), 1);
        let free = search(
            rows.clone(),
            "",
            None,
            CloudFilter {
                open_weight: false,
                free: true,
            },
            "",
        );
        assert_eq!(free.len(), 1, "unknown prices are not free");
        assert_eq!(
            search(rows.clone(), "", None, CloudFilter::default(), "createdAt")[0]["id"],
            "qwen/qwen3-8b:free"
        );
        assert!(search(rows, "", Some(Capability::Rerank), CloudFilter::default(), "").is_empty());
    }
}
