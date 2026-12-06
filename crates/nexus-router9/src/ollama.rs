//! File: crates/nexus-router9/src/ollama.rs
//!
//! Purpose: what 9router never asked Ollama: which models are in memory (`/api/ps`), how big a context each model
//! supports and whether it can call tools (`/api/show`), and an explicit, observable load step
//! (`/api/generate` with no prompt) before the chat request. This is the fix for the "loads, stops, loads, stops,
//! no status" loop: the router waits for the load with a long, separate timeout and reports progress, instead of
//! aborting at 60 s because no response headers arrived.
//! It also picks `num_ctx` per request: big enough for the prompt (Claude Code sends ~12k tokens), never smaller
//! than what is loaded (so a model is not reloaded for a smaller window), never above the configured cap.
//! Inputs: the Ollama base URL from the person's config; model names from the router.
//! Outputs: `ModelInfo`, `Loaded` lists, load results.
//! Security:
//!  - Only fixed Ollama paths are called; the model name goes in the JSON body, never in the URL (CWE-918, CWE-74).
//!  - Response bodies are size-capped before parsing (CWE-400).
//!  - Every call has a timeout; the load call's timeout is the configured `load_timeout_s` (CWE-400, fail closed).
//! Dependencies: reqwest, serde_json, tokio.

use serde_json::{json, Value};
use std::collections::HashMap;
use std::time::{Duration, Instant};

/// Largest `/api/ps` or `/api/show` body read (show includes the chat template and licence text).
const MAX_META_BYTES: usize = 4 * 1024 * 1024;

/// Facts about one model from `/api/show`.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct ModelInfo {
    /// Trained context length (`<arch>.context_length`), if reported.
    pub ctx_max: Option<u32>,
    /// `completion`, `tools`, `vision`, `thinking`, `embedding`, ...
    pub caps: Vec<String>,
    /// Ollama could not find the model (or it is a cloud-only manifest).
    pub missing: bool,
}

impl ModelInfo {
    pub fn can(&self, cap: &str) -> bool {
        self.caps.iter().any(|c| c == cap)
    }
}

/// One model currently in memory.
#[derive(Clone, Debug, PartialEq)]
pub struct Loaded {
    pub name: String,
    pub context_length: Option<u32>,
    pub size_vram: u64,
}

/// Small cache so routing does not call `/api/show` on every request.
#[derive(Default)]
pub struct InfoCache {
    map: HashMap<(String, String), (Instant, ModelInfo)>,
}

impl InfoCache {
    pub fn get(&self, base: &str, model: &str) -> Option<ModelInfo> {
        self.map
            .get(&(base.to_string(), model.to_string()))
            .filter(|(t, _)| t.elapsed() < Duration::from_secs(300))
            .map(|(_, i)| i.clone())
    }
    pub fn put(&mut self, base: &str, model: &str, info: ModelInfo) {
        if self.map.len() > 1024 {
            self.map.clear();
        }
        self.map.insert((base.to_string(), model.to_string()), (Instant::now(), info));
    }
}

async fn read_capped(resp: reqwest::Response) -> Result<Value, String> {
    let status = resp.status();
    let bytes = resp.bytes().await.map_err(|e| format!("Ollama read failed: {}", short(&e)))?;
    if bytes.len() > MAX_META_BYTES {
        return Err("Ollama answer too large".into());
    }
    let v: Value = serde_json::from_slice(&bytes).map_err(|_| "Ollama answer was not JSON".to_string())?;
    if !status.is_success() {
        return Err(v.get("error").and_then(Value::as_str).unwrap_or("Ollama error").to_string());
    }
    Ok(v)
}

/// Error text without URLs or OS details (CWE-209).
pub fn short(e: &reqwest::Error) -> String {
    if e.is_timeout() {
        "timed out".into()
    } else if e.is_connect() {
        "cannot connect (is the server running?)".into()
    } else {
        "request failed".into()
    }
}

/// Models in memory now.
pub async fn ps(http: &reqwest::Client, base: &str) -> Result<Vec<Loaded>, String> {
    let r = http.get(format!("{base}/api/ps")).timeout(Duration::from_secs(5)).send().await.map_err(|e| format!("Ollama {}", short(&e)))?;
    let v = read_capped(r).await?;
    Ok(v.get("models")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .map(|m| Loaded {
                    name: m.get("name").or(m.get("model")).and_then(Value::as_str).unwrap_or("").to_string(),
                    context_length: m.get("context_length").and_then(Value::as_u64).map(|c| c as u32),
                    size_vram: m.get("size_vram").and_then(Value::as_u64).unwrap_or(0),
                })
                .collect()
        })
        .unwrap_or_default())
}

/// Model facts from `/api/show`.
pub async fn show(http: &reqwest::Client, base: &str, model: &str) -> Result<ModelInfo, String> {
    let r = http
        .post(format!("{base}/api/show"))
        .json(&json!({"model": model}))
        .timeout(Duration::from_secs(15))
        .send()
        .await
        .map_err(|e| format!("Ollama {}", short(&e)))?;
    if r.status().as_u16() == 404 {
        return Ok(ModelInfo { missing: true, ..Default::default() });
    }
    let v = read_capped(r).await?;
    let ctx_max = v
        .get("model_info")
        .and_then(Value::as_object)
        .and_then(|o| o.iter().find(|(k, _)| k.ends_with(".context_length")).and_then(|(_, v)| v.as_u64()))
        .map(|c| c.min(u32::MAX as u64) as u32);
    let caps = v
        .get("capabilities")
        .and_then(Value::as_array)
        .map(|a| a.iter().filter_map(Value::as_str).map(str::to_string).collect())
        .unwrap_or_default();
    // A cloud-only manifest (no local weights) shows `remote_host`; treat it as not local.
    let missing = v.get("remote_host").is_some_and(|h| !h.is_null());
    Ok(ModelInfo { ctx_max, caps, missing })
}

/// Name match the way Ollama reports names (`qwen3` == `qwen3:latest`).
pub fn same_model(a: &str, b: &str) -> bool {
    let n = |s: &str| if s.contains(':') { s.to_string() } else { format!("{s}:latest") };
    n(a) == n(b)
}

/// Rough prompt token estimate: 1 token per 3.2 characters of JSON text. Conservative on purpose (code and JSON
/// tokenise worse than prose); overestimating costs some memory, underestimating silently cuts the prompt.
pub fn estimate_tokens(body: &Value) -> u64 {
    let mut chars = 0usize;
    if let Some(m) = body.get("messages") {
        chars += m.to_string().len();
    }
    if let Some(t) = body.get("tools") {
        chars += t.to_string().len();
    }
    (chars as f64 / 3.2).ceil() as u64
}

/// Context decision for one request on one Ollama model.
#[derive(Clone, Debug, PartialEq)]
pub enum CtxPlan {
    /// Use this `num_ctx`; `num_predict` caps output so prompt + output fit.
    Fit { num_ctx: u32, num_predict: u64 },
    /// The prompt cannot fit within this model's limits; try another member (never truncate silently).
    TooBig { need: u64, limit: u32 },
}

/// Picks `num_ctx`: prompt + room for output, rounded up to a multiple of 4096 (KV memory grows with it), at least `min`, at most
/// min(`max`, model's trained length). Keeps an already-loaded larger window to avoid a reload.
pub fn plan_ctx(prompt_tokens: u64, max_tokens: Option<u64>, min: u32, max: u32, model_max: Option<u32>, loaded_ctx: Option<u32>) -> CtxPlan {
    let limit = model_max.map_or(max, |m| m.min(max)).max(2048);
    // Room for the answer: what the client asked, but plan at least 2k and at most 8k when sizing the window.
    let want_out = max_tokens.unwrap_or(4096).clamp(256, 8192);
    let need = prompt_tokens + want_out.min(2048);
    if prompt_tokens + 256 > limit as u64 {
        return CtxPlan::TooBig { need, limit };
    }
    let mut ctx = need.max(min as u64).div_ceil(4096).saturating_mul(4096).min(limit as u64) as u32;
    if let Some(l) = loaded_ctx {
        if l >= ctx && l <= limit {
            ctx = l; // SECURITY/robustness: reuse the loaded window, no reload (this is the thrash fix).
        }
    }
    let room = (ctx as u64).saturating_sub(prompt_tokens).max(256);
    let num_predict = max_tokens.unwrap_or(room).min(room);
    CtxPlan::Fit { num_ctx: ctx, num_predict }
}

/// Loads a model (or confirms it is loaded) with the chosen window and keep-alive. Returns how long it took.
/// Ollama answers `{"done":true,"done_reason":"load"}` once the model is in memory.
pub async fn preload(http: &reqwest::Client, base: &str, model: &str, num_ctx: u32, keep_alive: &str, timeout: Duration) -> Result<Duration, String> {
    let t0 = Instant::now();
    let r = http
        .post(format!("{base}/api/generate"))
        .json(&json!({"model": model, "keep_alive": keep_alive, "options": {"num_ctx": num_ctx}}))
        .timeout(timeout)
        .send()
        .await
        .map_err(|e| format!("loading {model}: {}", short(&e)))?;
    let v = read_capped(r).await.map_err(|e| format!("loading {model}: {e}"))?;
    if v.get("done").and_then(Value::as_bool) != Some(true) {
        return Err(format!("loading {model}: Ollama did not confirm the load"));
    }
    Ok(t0.elapsed())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ctx_plan_grows_for_agents_and_reuses_loaded() {
        // Claude Code sized prompt: ~12k tokens, max_tokens 32000.
        match plan_ctx(12_000, Some(32_000), 8192, 32768, Some(32768), None) {
            CtxPlan::Fit { num_ctx, num_predict } => {
                assert_eq!(num_ctx, 16384);
                assert_eq!(num_predict, 4384);
            }
            p => panic!("{p:?}"),
        }
        // Small chat uses the floor, not Ollama's 4096 default.
        assert!(matches!(plan_ctx(50, None, 8192, 32768, None, None), CtxPlan::Fit { num_ctx: 8192, .. }));
        // A loaded 32k window is reused for a request that needs 8k: no reload.
        assert!(matches!(plan_ctx(50, None, 8192, 32768, None, Some(32768)), CtxPlan::Fit { num_ctx: 32768, .. }));
        // Model trained for 4k cannot take a 12k prompt: refuse instead of truncating.
        assert!(matches!(plan_ctx(12_000, None, 8192, 32768, Some(4096), None), CtxPlan::TooBig { .. }));
    }

    #[test]
    fn names_match_latest() {
        assert!(same_model("qwen3", "qwen3:latest"));
        assert!(!same_model("qwen3:8b", "qwen3:latest"));
    }
}
