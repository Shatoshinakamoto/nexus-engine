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
    /// Parameter count (`general.parameter_count`), when reported. Used by the warm-pool planner.
    pub params: Option<u64>,
    /// Transformer layers (`<arch>.block_count`).
    pub layers: Option<u32>,
    /// Width of one K (or V) row per layer: `head_count_kv * key_length` (or embedding / heads * kv heads).
    pub kv_dim: Option<u32>,
    /// Model family from `details.family` (`llama`, `qwen3`, ...).
    pub family: String,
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
    /// Total bytes the loaded model uses (weights + KV + buffers), as Ollama reports it.
    pub size: u64,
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
        self.map.insert(
            (base.to_string(), model.to_string()),
            (Instant::now(), info),
        );
    }
}

async fn read_capped(resp: reqwest::Response) -> Result<Value, String> {
    let status = resp.status();
    let bytes = resp
        .bytes()
        .await
        .map_err(|e| format!("Ollama read failed: {}", short(&e)))?;
    if bytes.len() > MAX_META_BYTES {
        return Err("Ollama answer too large".into());
    }
    let v: Value =
        serde_json::from_slice(&bytes).map_err(|_| "Ollama answer was not JSON".to_string())?;
    if !status.is_success() {
        return Err(v
            .get("error")
            .and_then(Value::as_str)
            .unwrap_or("Ollama error")
            .to_string());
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
pub async fn ps(http: &nexus_tls::RoutedClient, base: &str) -> Result<Vec<Loaded>, String> {
    let r = http
        .get(format!("{base}/api/ps"))
        .timeout(Duration::from_secs(5))
        .send()
        .await
        .map_err(|e| format!("Ollama {}", short(&e)))?;
    let v = read_capped(r).await?;
    Ok(v.get("models")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .map(|m| Loaded {
                    name: m
                        .get("name")
                        .or(m.get("model"))
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string(),
                    context_length: m
                        .get("context_length")
                        .and_then(Value::as_u64)
                        .map(|c| c as u32),
                    size_vram: m.get("size_vram").and_then(Value::as_u64).unwrap_or(0),
                    size: m.get("size").and_then(Value::as_u64).unwrap_or(0),
                })
                .collect()
        })
        .unwrap_or_default())
}

/// Model facts from `/api/show`.
pub async fn show(
    http: &nexus_tls::RoutedClient,
    base: &str,
    model: &str,
) -> Result<ModelInfo, String> {
    let r = http
        .post(format!("{base}/api/show"))
        .json(&json!({"model": model}))
        .timeout(Duration::from_secs(15))
        .send()
        .await
        .map_err(|e| format!("Ollama {}", short(&e)))?;
    if r.status().as_u16() == 404 {
        // Some Ollama-compatible servers list a model in /api/tags but cannot describe it in /api/show (the NEXUS
        // runtime's direct-load GGUF models, found in a live run 2026-12-06). A listed model with local weights is
        // installed; its facts stay unknown, so the planner and context logic fall back to safe defaults.
        let listed = tags(http, base)
            .await
            .unwrap_or_default()
            .into_iter()
            .any(|m| m.name == model && !m.cloud);
        return Ok(ModelInfo {
            missing: !listed,
            ..Default::default()
        });
    }
    let v = read_capped(r).await?;
    let ctx_max = v
        .get("model_info")
        .and_then(Value::as_object)
        .and_then(|o| {
            o.iter()
                .find(|(k, _)| k.ends_with(".context_length"))
                .and_then(|(_, v)| v.as_u64())
        })
        .map(|c| c.min(u32::MAX as u64) as u32);
    let caps = v
        .get("capabilities")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default();
    // A cloud-only manifest (no local weights) shows `remote_host`; treat it as not local.
    let missing = v.get("remote_host").is_some_and(|h| !h.is_null());
    let mi = v.get("model_info").and_then(Value::as_object);
    let num = |suffix: &str| -> Option<u64> {
        mi.and_then(|o| {
            o.iter()
                .find(|(k, _)| k.ends_with(suffix))
                .and_then(|(_, v)| v.as_u64())
        })
    };
    let params = num("general.parameter_count");
    let layers = num(".block_count").map(|x| x.min(100_000) as u32);
    let kv_heads = num(".attention.head_count_kv");
    let heads = num(".attention.head_count");
    let key_len = num(".attention.key_length");
    let emb = num(".embedding_length");
    // KV row width: explicit key length when given, else embedding / heads (standard attention).
    let kv_dim = match (kv_heads.or(heads), key_len, emb, heads) {
        (Some(kvh), Some(kl), _, _) => Some(kvh * kl),
        (Some(kvh), None, Some(e), Some(h)) if h > 0 => Some(kvh * (e / h)),
        _ => None,
    }
    .map(|x| x.min(1 << 24) as u32);
    let family = v
        .pointer("/details/family")
        .and_then(Value::as_str)
        .unwrap_or("")
        .chars()
        .take(64)
        .collect();
    Ok(ModelInfo {
        ctx_max,
        caps,
        missing,
        params,
        layers,
        kv_dim,
        family,
    })
}

/// One installed model from `/api/tags`.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Installed {
    pub name: String,
    /// Size of the weights on disk, bytes.
    pub size: u64,
    /// Cloud-only entries have no local weights (`remote_host` set or size 0).
    pub cloud: bool,
}

/// Installed models (`/api/tags`), capped at 512 entries.
pub async fn tags(http: &nexus_tls::RoutedClient, base: &str) -> Result<Vec<Installed>, String> {
    let r = http
        .get(format!("{base}/api/tags"))
        .timeout(Duration::from_secs(10))
        .send()
        .await
        .map_err(|e| format!("Ollama {}", short(&e)))?;
    let v = read_capped(r).await?;
    Ok(v.get("models")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .take(512)
                .map(|m| {
                    let size = m.get("size").and_then(Value::as_u64).unwrap_or(0);
                    Installed {
                        name: m
                            .get("name")
                            .or(m.get("model"))
                            .and_then(Value::as_str)
                            .unwrap_or("")
                            .chars()
                            .take(200)
                            .collect(),
                        size,
                        cloud: m.get("remote_host").is_some_and(|h| !h.is_null())
                            || size < 1024 * 1024,
                    }
                })
                .filter(|i| !i.name.is_empty())
                .collect()
        })
        .unwrap_or_default())
}

/// Asks Ollama to unload a model now (`keep_alive: 0`). Errors are returned as short text.
pub async fn unload(http: &nexus_tls::RoutedClient, base: &str, model: &str) -> Result<(), String> {
    let r = http
        .post(format!("{base}/api/generate"))
        .json(&json!({"model": model, "prompt": "", "stream": false, "keep_alive": 0, "options": {"num_predict": 0}}))
        .timeout(Duration::from_secs(30))
        .send()
        .await
        .map_err(|e| format!("unloading {model}: {}", short(&e)))?;
    read_capped(r)
        .await
        .map(|_| ())
        .map_err(|e| format!("unloading {model}: {e}"))
}

/// Ollama reads a JSON string keep-alive as a Go duration ("30m") and a JSON number as seconds; "-1" or "0" as a
/// string is refused ("missing unit"), so plain integers are sent as numbers (-1 = keep loaded until told).
pub fn keep_alive_json(k: &str) -> Value {
    match k.trim().parse::<i64>() {
        Ok(n) => json!(n),
        Err(_) => json!(k.trim()),
    }
}

/// Bytes the KV cache of `num_ctx` tokens takes (K and V, f16, every layer). `None` when the shape is unknown.
pub fn kv_bytes(info: &ModelInfo, num_ctx: u32) -> Option<u64> {
    Some(2 * info.layers? as u64 * num_ctx as u64 * info.kv_dim? as u64 * 2)
}

/// Name match the way Ollama reports names (`qwen3` == `qwen3:latest`).
pub fn same_model(a: &str, b: &str) -> bool {
    let n = |s: &str| {
        if s.contains(':') {
            s.to_string()
        } else {
            format!("{s}:latest")
        }
    };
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
pub fn plan_ctx(
    prompt_tokens: u64,
    max_tokens: Option<u64>,
    min: u32,
    max: u32,
    model_max: Option<u32>,
    loaded_ctx: Option<u32>,
) -> CtxPlan {
    let limit = model_max.map_or(max, |m| m.min(max)).max(2048);
    // Room for the answer: what the client asked, but plan at least 2k and at most 8k when sizing the window.
    let want_out = max_tokens.unwrap_or(4096).clamp(256, 8192);
    let need = prompt_tokens + want_out.min(2048);
    if prompt_tokens + 256 > limit as u64 {
        return CtxPlan::TooBig { need, limit };
    }
    let mut ctx = need
        .max(min as u64)
        .div_ceil(4096)
        .saturating_mul(4096)
        .min(limit as u64) as u32;
    if let Some(l) = loaded_ctx {
        if l >= ctx && l <= limit {
            ctx = l; // SECURITY/robustness: reuse the loaded window, no reload (this is the thrash fix).
        }
    }
    let room = (ctx as u64).saturating_sub(prompt_tokens).max(256);
    let num_predict = max_tokens.unwrap_or(room).min(room);
    CtxPlan::Fit {
        num_ctx: ctx,
        num_predict,
    }
}

/// Loads a model (or confirms it is loaded) with the chosen window and keep-alive. Returns how long it took.
/// Ollama answers `{"done":true,"done_reason":"load"}` once the model is in memory.
pub async fn preload(
    http: &nexus_tls::RoutedClient,
    base: &str,
    model: &str,
    num_ctx: u32,
    keep_alive: &str,
    timeout: Duration,
) -> Result<Duration, String> {
    let t0 = Instant::now();
    let r = http
        .post(format!("{base}/api/generate"))
        // `prompt: ""` + `num_predict: 0` is a load-only request: Ollama treats an empty prompt as "load", and the
        // NEXUS runtime (which requires the field and would otherwise generate) stops at 0 tokens. `stream: false`
        // gets one JSON answer from both.
        .json(&json!({"model": model, "prompt": "", "stream": false, "keep_alive": keep_alive_json(keep_alive), "options": {"num_ctx": num_ctx, "num_predict": 0}}))
        .timeout(timeout)
        .send()
        .await
        .map_err(|e| format!("loading {model}: {}", short(&e)))?;
    let v = read_capped(r)
        .await
        .map_err(|e| format!("loading {model}: {e}"))?;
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
            CtxPlan::Fit {
                num_ctx,
                num_predict,
            } => {
                assert_eq!(num_ctx, 16384);
                assert_eq!(num_predict, 4384);
            }
            p => panic!("{p:?}"),
        }
        // Small chat uses the floor, not Ollama's 4096 default.
        assert!(matches!(
            plan_ctx(50, None, 8192, 32768, None, None),
            CtxPlan::Fit { num_ctx: 8192, .. }
        ));
        // A loaded 32k window is reused for a request that needs 8k: no reload.
        assert!(matches!(
            plan_ctx(50, None, 8192, 32768, None, Some(32768)),
            CtxPlan::Fit { num_ctx: 32768, .. }
        ));
        // Model trained for 4k cannot take a 12k prompt: refuse instead of truncating.
        assert!(matches!(
            plan_ctx(12_000, None, 8192, 32768, Some(4096), None),
            CtxPlan::TooBig { .. }
        ));
    }

    #[test]
    fn keep_alive_numbers_are_numbers() {
        assert_eq!(keep_alive_json("-1"), json!(-1));
        assert_eq!(keep_alive_json("30m"), json!("30m"));
    }

    #[test]
    fn names_match_latest() {
        assert!(same_model("qwen3", "qwen3:latest"));
        assert!(!same_model("qwen3:8b", "qwen3:latest"));
    }
}
