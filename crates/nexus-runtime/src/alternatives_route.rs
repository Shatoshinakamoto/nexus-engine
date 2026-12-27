// =============================================================================
// File: crates/nexus-runtime/src/alternatives_route.rs
// @security CWE-20, CWE-200, CWE-400, CWE-770; NIST AC-4, SI-10, SC-5; OWASP LLM01/LLM10: see "Security" below.
// Purpose: `POST /v1/nexus/alternatives` (RTM-13): several answers to one chat prompt. The prompt is read once and
//          the answers share every decode pass (`superposed_drafts::run_alternatives`), so three answers cost far less
//          than three requests, and each equals the request with its own seed.
// Inputs:  JSON body {model, messages, k | seeds, max_tokens, temperature, top_p, top_k} (untrusted).
// Outputs: {model, answers: [{seed, text, tokens, finish_reason}], batched, prompt_tokens, prefill_ms, decode_ms}.
// Trust boundary: the network client; the model's own text on the way out.
// Security:
//   - CWE-20 / NIST SI-10: unknown fields are refused; numbers are range-checked here and by `GenParams::validate`.
//   - CWE-770 / NIST SC-5: at most `MAX_SUPERPOSED_K` answers, each with its own KV; a client that hangs up stops the
//     work at the next token (CWE-400).
//   - NIST AC-4: every message and every answer passes the content gate, as on the chat routes.
// Dependencies: axum, serde and tokio (already used by the server). No new crates.
// =============================================================================

use crate::media_content_gate::Stage;
use crate::sampler::GenParams;
use crate::server::{gate_chat_text, ApiError, RuntimeAppState};
use crate::superposed_drafts::{run_alternatives, MAX_SUPERPOSED_K};
use crate::tokenizer::ChatMessageInput;
use crate::RuntimeError;
use axum::extract::State;
use axum::Json;
use serde::Deserialize;
use std::sync::Arc;

/// Answers written when the body names neither `k` nor `seeds`.
const DEFAULT_K: usize = 3;
/// Reply length when the body names none.
const DEFAULT_MAX_TOKENS: usize = 512;

/// Body of `POST /v1/nexus/alternatives`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct AlternativesRequest {
    /// Model name, as on the chat routes.
    model: String,
    /// The conversation; at least one message.
    messages: Vec<ChatMessageInput>,
    /// Number of answers, `1..=8` (default 3). Their seeds are `seed`, `seed + 1`, ...
    #[serde(default)]
    k: Option<usize>,
    /// First seed for `k` (default 42).
    #[serde(default)]
    seed: Option<u64>,
    /// Exact seeds, one per answer; not together with `k` or `seed`.
    #[serde(default)]
    seeds: Option<Vec<u64>>,
    #[serde(default)]
    max_tokens: Option<usize>,
    /// Default 0.7: at 0 every answer would be the same.
    #[serde(default)]
    temperature: Option<f32>,
    #[serde(default)]
    top_p: Option<f32>,
    #[serde(default)]
    top_k: Option<usize>,
}

impl AlternativesRequest {
    /// The seeds of the answers, checked before any model is loaded.
    ///
    /// # Errors
    /// `InvalidInput` for no answers, more than [`MAX_SUPERPOSED_K`], or `seeds` together with `k` / `seed`.
    fn seeds(&self) -> Result<Vec<u64>, RuntimeError> {
        let seeds = match (&self.seeds, self.k, self.seed) {
            (Some(s), None, None) => s.clone(),
            (None, k, seed) => {
                // SECURITY: bounded before the list is built (CWE-770).
                let k = k.unwrap_or(DEFAULT_K).min(MAX_SUPERPOSED_K + 1);
                let first = seed.unwrap_or_else(|| GenParams::default().seed);
                (0..k as u64).map(|i| first.wrapping_add(i)).collect()
            }
            _ => {
                return Err(RuntimeError::InvalidInput(
                    "give either `seeds`, or `k` and `seed`".into(),
                ))
            }
        };
        if seeds.is_empty() || seeds.len() > MAX_SUPERPOSED_K {
            return Err(RuntimeError::InvalidInput(format!(
                "ask for 1 to {MAX_SUPERPOSED_K} alternatives"
            )));
        }
        Ok(seeds)
    }
}

/// `POST /v1/nexus/alternatives`.
///
/// # Errors
/// 400 for a bad body, a prompt that does not fit, or text the content gate refuses; model loading errors as on the
/// chat routes.
pub(crate) async fn handle_alternatives(
    State(state): State<Arc<RuntimeAppState>>,
    Json(req): Json<AlternativesRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let seeds = req.seeds()?;
    if req.messages.is_empty() {
        return Err(RuntimeError::InvalidInput("messages must not be empty".into()).into());
    }
    let d = GenParams::default();
    let params = GenParams {
        max_tokens: req.max_tokens.unwrap_or(DEFAULT_MAX_TOKENS),
        temperature: req.temperature.unwrap_or(0.7),
        top_p: req.top_p.unwrap_or(d.top_p),
        top_k: req.top_k.unwrap_or(d.top_k),
        ..d
    };
    params.validate()?;
    let model = crate::direct_load::resolve_model_request(&state.models_dir, &req.model)?;
    // SECURITY: the prompt passes the content gate before a model is loaded (NIST AC-4).
    for m in &req.messages {
        gate_chat_text(&state, &m.content, Stage::Prompt).await?;
    }
    let engine = state.get_or_load_engine(&model).await?;
    let (alive, _alive_guard) = crate::request_cancel::alive();
    let messages = req.messages;
    let run_seeds = seeds.clone();
    let a = tokio::task::spawn_blocking(move || {
        // SECURITY: a client that hung up stops the work (CWE-400).
        let _cancel = crate::request_cancel::CancelGuard::set(move || {
            !alive.load(std::sync::atomic::Ordering::Relaxed)
        });
        let ids = engine.chat_prompt_token_ids(&messages)?;
        run_alternatives(&engine, ids, &params, &run_seeds)
    })
    .await
    .map_err(|_| RuntimeError::InvalidInput("the alternatives task failed".into()))??;
    for r in &a.results {
        gate_chat_text(&state, &r.text, Stage::Output).await?;
    }
    let answers: Vec<serde_json::Value> = a
        .results
        .iter()
        .zip(&seeds)
        .map(|(r, seed)| {
            serde_json::json!({
                "seed": seed,
                "text": r.text,
                "tokens": r.generated_tokens,
                "finish_reason": r.finish_reason,
            })
        })
        .collect();
    Ok(Json(serde_json::json!({
        "model": model,
        "answers": answers,
        "batched": a.batched,
        "prompt_tokens": a.results.first().map_or(0, |r| r.prompt_tokens),
        "prefill_ms": a.prefill_ms,
        "decode_ms": a.decode_ms,
    })))
}
