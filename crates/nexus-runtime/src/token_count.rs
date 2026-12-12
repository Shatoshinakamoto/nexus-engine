// =============================================================================
// File: crates/nexus-runtime/src/token_count.rs
// Purpose: NTI-73 (docs/roadmap/NATIVE-TOOLS-INTEGRATION-PLAN.md): `POST /v1/nexus/tokens/count` counts tokens with
//          a model's OWN tokenizer (the one the runtime uses for its prompts), for several texts in one call. `nexus
//          pack --tokenizer MODEL` uses it so a pack's per-file counts and its token budget are exact for the model
//          that will read the pack, instead of the 4-characters-per-token estimate.
// Inputs:  JSON `{"model": NAME, "texts": [TEXT, ...], "add_special": false}` from a local client (untrusted).
// Outputs: JSON `{"model", "counts": [N, ...], "total", "add_special", "tokenizer"}`; errors use the runtime's
//          OpenAI-style error body.
// Trust boundary: the request body. The texts are only tokenized: never generated from, stored or logged.
// Security controls:
//   - Inference-class route like `/v1/completions` (it loads the named model on first use, nothing else changes),
//     so it is not a management route; the runtime binds loopback by default (NIST AC-3, CM-7).
//   - Model name through `validate_model_name` (no path separators, no `..`, bounded length; CWE-22, CWE-20).
//   - Bounded work: at most MAX_TEXTS texts; the route body limit (4 MiB, `api_surface`) bounds the bytes; the
//     tokenizer runs on the blocking pool so the async workers stay free (CWE-400, CWE-770).
//   - No content gate: no model output is produced and the text goes nowhere; the counts are numbers only.
//   - Errors carry fixed text (CWE-209); unknown JSON fields are refused (CWE-20).
// Dependencies: serde/serde_json/axum (existing runtime dependencies).
// =============================================================================

use crate::error::RuntimeError;
use crate::server::{validate_model_name, ApiError, RuntimeAppState};
use axum::extract::State;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::Deserialize;
use std::sync::Arc;

/// Most texts counted in one request (a pack sends one text per file, in batches).
pub const MAX_TEXTS: usize = 4096;

/// The request body of `POST /v1/nexus/tokens/count`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TokenCountRequest {
    /// Model name as the other inference routes take it (a file in the models folder, without its extension).
    pub model: String,
    /// The texts to count (1..=MAX_TEXTS).
    pub texts: Vec<String>,
    /// Count the model's start-of-text token too (what a raw `/v1/completions` prompt carries). Default false: the
    /// text's own tokens only, which is what adding a file to a larger prompt costs.
    #[serde(default)]
    pub add_special: bool,
}

/// Checks the request shape before any model is loaded (split out for unit tests).
///
/// # Errors
/// A fixed `RuntimeError::InvalidInput` message when the text list is empty or too long.
pub fn check_request(req: &TokenCountRequest) -> Result<String, RuntimeError> {
    let model = validate_model_name(&req.model)?;
    if req.texts.is_empty() {
        return Err(RuntimeError::InvalidInput(
            "texts must hold at least one text".into(),
        ));
    }
    if req.texts.len() > MAX_TEXTS {
        return Err(RuntimeError::InvalidInput(format!(
            "at most {MAX_TEXTS} texts per request"
        )));
    }
    Ok(model)
}

/// `POST /v1/nexus/tokens/count`: token counts of each text with the named model's own tokenizer.
///
/// # Security
/// See the file header: validated name and bounded input before the (possibly slow) model load; tokenizing happens on
/// the blocking pool; nothing is stored, logged or generated.
pub(crate) async fn handle_tokens_count(
    State(state): State<Arc<RuntimeAppState>>,
    Json(req): Json<TokenCountRequest>,
) -> Result<Response, ApiError> {
    // SECURITY: shape and name are checked before any model is loaded (CWE-20, CWE-400).
    let model = check_request(&req)?;
    let engine = state.get_or_load_engine(&model).await?;
    let add_special = req.add_special;
    let texts = req.texts;
    let (counts, kind) = tokio::task::spawn_blocking(move || {
        let tok = engine.tokenizer();
        let counts: Vec<u64> = texts
            .iter()
            .map(|t| tok.encode(t, add_special).len() as u64)
            .collect();
        (counts, tok.kind().to_string())
    })
    .await
    .map_err(|_| RuntimeError::InvalidInput("tokenizer task failed".into()))?;
    let total: u64 = counts.iter().sum();
    Ok(Json(serde_json::json!({
        "model": model,
        "counts": counts,
        "total": total,
        "add_special": add_special,
        "tokenizer": kind,
    }))
    .into_response())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn req(model: &str, n: usize) -> TokenCountRequest {
        TokenCountRequest {
            model: model.into(),
            texts: vec!["a".into(); n],
            add_special: false,
        }
    }

    #[test]
    fn requests_are_checked_before_any_load() {
        assert!(check_request(&req("qwen2.5-1.5b", 1)).is_ok());
        assert!(check_request(&req("qwen2.5-1.5b", 0)).is_err());
        assert!(check_request(&req("qwen2.5-1.5b", MAX_TEXTS + 1)).is_err());
        // SECURITY: CWE-22 — no path in a model name.
        assert!(check_request(&req("../etc/passwd", 1)).is_err());
        assert!(check_request(&req("a/b", 1)).is_err());
        // Unknown fields are refused.
        let bad =
            serde_json::from_str::<TokenCountRequest>(r#"{"model":"m","texts":["x"],"extra":1}"#);
        assert!(bad.is_err());
    }
}
