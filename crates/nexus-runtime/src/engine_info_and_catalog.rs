// =============================================================================
// File: crates/nexus-runtime/src/engine_info_and_catalog.rs
// Purpose: `ALR-1`, `ALR-8`, `NTI-99`, and `NTI-125`:
//   - `GET /v1/nexus/engine/info` (`ALR-1` Engine Protocol v1 descriptor matching
//     `docs/specs/engine-protocol-v1.schema.json`)
//   - `ALR-8` `"native"` vs `"alternative"` benchmark matrix tagger
//   - `NTI-99` Gemini `/v1beta/models/*:generateContent` /
//     `:streamGenerateContent` pure request/response translator
//   - `NTI-125` OpenRouter open-weight catalog validator (bounds + HTTPS/host guard)
// Security: CWE-20 (Input Validation), CWE-400 (Resource Bounds), CWE-918 (SSRF
//           allow-list for open-weight links; zero outbound HTTP calls here).
// Dependencies: std, serde.
// =============================================================================

//! `ALR-1`, `ALR-8`, `NTI-99`, and `NTI-125` engine metadata and catalog helpers.

use serde::{Deserialize, Serialize};

/// Maximum entries accepted in one OpenRouter catalog validation call (`CWE-400`).
pub const MAX_OPENROUTER_MODELS: usize = 512;
/// Maximum messages in one Gemini generateContent translation (`CWE-400`).
pub const MAX_GEMINI_CONTENTS: usize = 128;
/// Maximum context length accepted in OpenRouter catalog entries (`CWE-20`).
pub const MAX_CONTEXT_LENGTH: u32 = 4_000_000;

/// Allow-listed HTTPS hosts for open-weight model links (`NTI-125`, `CWE-918`).
const OPEN_WEIGHT_HOST_ALLOWLIST: &[&str] = &[
    "huggingface.co",
    "github.com",
    "modelscope.cn",
    "ollama.com",
    "kaggle.com",
];

/// Canonical native engine IDs labeled `"native"` under `ALR-8`.
const NATIVE_ENGINE_IDS: &[&str] = &[
    "nexus-runtime",
    "nexus-native",
    "nexus-engine",
    "nexus-native-v1",
];

/// Capability flags matching `docs/specs/engine-protocol-v1.schema.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EngineInfoCapabilities {
    pub streaming: bool,
    pub mid_prompt_injection: bool,
    pub images: bool,
    pub audio: bool,
    pub umfs_v1: bool,
    pub loop_k_pools: bool,
}

/// Response body for `GET /v1/nexus/engine/info` (`ALR-1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EngineInfoResponse {
    pub name: String,
    pub language: String,
    pub version: String,
    pub devices: Vec<String>,
    pub model_formats: Vec<String>,
    pub capabilities: EngineInfoCapabilities,
}

/// Returns the static, zero-side-effect (`CCR-1` GPU-safe) Engine Protocol v1 descriptor.
#[must_use]
pub fn build_native_engine_info() -> EngineInfoResponse {
    EngineInfoResponse {
        name: "nexus-runtime".to_string(),
        language: "rust".to_string(),
        version: env!("CARGO_PKG_VERSION").to_string(),
        devices: vec!["cpu".to_string(), "wgpu-opt-in".to_string()],
        model_formats: vec![
            "nexus-v1".to_string(),
            "gguf".to_string(),
            "safetensors".to_string(),
            "onnx".to_string(),
            "ollama".to_string(),
            "lmstudio".to_string(),
        ],
        capabilities: EngineInfoCapabilities {
            streaming: true,
            mid_prompt_injection: true,
            images: true,
            audio: true,
            umfs_v1: true,
            loop_k_pools: true,
        },
    }
}

/// Engine origin label required by `ALR-8` (`"native"` vs `"alternative"`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EngineOrigin {
    Native,
    Alternative,
}

/// Input to the `ALR-8` benchmark matrix tagger.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BenchmarkMatrixInput {
    pub engine_id: String,
    pub model_format: String,
    pub device: String,
    pub prompt_set_id: String,
    pub tokens_per_sec: f64,
    pub ttft_ms: f64,
}

/// Tagged `ALR-8` benchmark matrix entry.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BenchmarkMatrixEntry {
    pub engine_id: String,
    pub model_format: String,
    pub device: String,
    pub prompt_set_id: String,
    pub tokens_per_sec: f64,
    pub ttft_ms: f64,
    pub label: EngineOrigin,
}

fn is_ascii_id(s: &str, max_len: usize) -> bool {
    !s.is_empty()
        && s.len() <= max_len
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'/'))
}

/// Tags a benchmark matrix observation as `"native"` or `"alternative"` (`ALR-8`).
pub fn tag_benchmark_matrix_entry(
    input: &BenchmarkMatrixInput,
) -> Result<BenchmarkMatrixEntry, String> {
    if !is_ascii_id(&input.engine_id, 64)
        || !is_ascii_id(&input.model_format, 32)
        || !is_ascii_id(&input.device, 32)
        || !is_ascii_id(&input.prompt_set_id, 64)
    {
        return Err("engine_id/model_format/device/prompt_set_id must be valid ASCII IDs".into());
    }
    if !input.tokens_per_sec.is_finite() || input.tokens_per_sec < 0.0 {
        return Err("tokens_per_sec must be finite and >= 0.0".to_string());
    }
    if !input.ttft_ms.is_finite() || input.ttft_ms < 0.0 {
        return Err("ttft_ms must be finite and >= 0.0".to_string());
    }
    let normalized = input.engine_id.to_ascii_lowercase();
    let label = if NATIVE_ENGINE_IDS.contains(&normalized.as_str()) {
        EngineOrigin::Native
    } else {
        EngineOrigin::Alternative
    };
    Ok(BenchmarkMatrixEntry {
        engine_id: input.engine_id.clone(),
        model_format: input.model_format.clone(),
        device: input.device.clone(),
        prompt_set_id: input.prompt_set_id.clone(),
        tokens_per_sec: input.tokens_per_sec,
        ttft_ms: input.ttft_ms,
        label,
    })
}

/// Gemini `parts[]` entry (`NTI-99`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GeminiPart {
    pub text: String,
}

/// Gemini `contents[]` or `systemInstruction` block (`NTI-99`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GeminiContent {
    #[serde(default)]
    pub role: Option<String>,
    pub parts: Vec<GeminiPart>,
}

/// Subset of Gemini `generationConfig` translated to OpenAI parameters (`NTI-99`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GeminiGenerationConfig {
    #[serde(default)]
    pub temperature: Option<f64>,
    #[serde(default, alias = "maxOutputTokens")]
    pub max_output_tokens: Option<u32>,
    #[serde(default, alias = "topP")]
    pub top_p: Option<f64>,
}

/// Subset of Gemini `/v1beta/models/*:generateContent` request body (`NTI-99`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GeminiGenerateContentRequest {
    pub contents: Vec<GeminiContent>,
    #[serde(default, alias = "systemInstruction")]
    pub system_instruction: Option<GeminiContent>,
    #[serde(default, alias = "generationConfig")]
    pub generation_config: Option<GeminiGenerationConfig>,
}

/// OpenAI-compatible chat message produced by the `NTI-99` translator.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpenAiChatMessage {
    pub role: String,
    pub content: String,
}

/// OpenAI-compatible chat completion request produced by `gemini_to_openai_request`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct OpenAiChatRequest {
    pub model: String,
    pub messages: Vec<OpenAiChatMessage>,
    pub temperature: Option<f64>,
    pub max_tokens: Option<u32>,
    pub top_p: Option<f64>,
    pub stream: bool,
}

/// Minimal OpenAI-compatible response accepted by `openai_to_gemini_response`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpenAiChatResponse {
    pub id: String,
    pub model: String,
    pub content: String,
    pub finish_reason: String,
    pub prompt_tokens: u32,
    pub completion_tokens: u32,
}

/// Gemini candidate block (`NTI-99`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GeminiCandidate {
    pub content: GeminiContent,
    #[serde(rename = "finishReason")]
    pub finish_reason: String,
}

/// Gemini token usage block (`NTI-99`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GeminiUsageMetadata {
    #[serde(rename = "promptTokenCount")]
    pub prompt_token_count: u32,
    #[serde(rename = "candidatesTokenCount")]
    pub candidates_token_count: u32,
    #[serde(rename = "totalTokenCount")]
    pub total_token_count: u32,
}

/// Gemini `generateContent` response body (`NTI-99`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GeminiGenerateContentResponse {
    pub candidates: Vec<GeminiCandidate>,
    #[serde(rename = "usageMetadata")]
    pub usage_metadata: GeminiUsageMetadata,
    #[serde(rename = "modelVersion")]
    pub model_version: String,
}

/// Parses a Gemini path segment `<model>:generateContent` or `<model>:streamGenerateContent`.
pub fn parse_gemini_model_action(path_segment: &str) -> Result<(String, bool), String> {
    let (model, action) = path_segment.split_once(':').ok_or_else(|| {
        "Gemini action must be '<model>:generateContent' or ':streamGenerateContent'".to_string()
    })?;
    let stream = match action {
        "generateContent" => false,
        "streamGenerateContent" => true,
        _ => return Err(format!("unsupported Gemini action '{action}'")),
    };
    if model.is_empty()
        || model.contains("..")
        || model.contains('\\')
        || model.contains('/')
        || !is_ascii_id(model, 128)
    {
        return Err("invalid Gemini model identifier".to_string());
    }
    Ok((model.to_string(), stream))
}

/// Translates a Gemini `generateContent` request into an OpenAI chat request (`NTI-99`).
pub fn gemini_to_openai_request(
    model_action: &str,
    req: &GeminiGenerateContentRequest,
) -> Result<OpenAiChatRequest, String> {
    let (model, stream) = parse_gemini_model_action(model_action)?;
    if req.contents.is_empty() || req.contents.len() > MAX_GEMINI_CONTENTS {
        return Err(format!(
            "contents must contain 1..={MAX_GEMINI_CONTENTS} entries"
        ));
    }

    let mut messages = Vec::with_capacity(req.contents.len() + 1);
    if let Some(sys) = &req.system_instruction {
        let joined: String = sys
            .parts
            .iter()
            .map(|p| p.text.as_str())
            .collect::<Vec<_>>()
            .join("\n");
        if !joined.is_empty() {
            messages.push(OpenAiChatMessage {
                role: "system".to_string(),
                content: joined,
            });
        }
    }

    for entry in &req.contents {
        if entry.parts.is_empty() {
            return Err("each Gemini content block must contain at least one part".to_string());
        }
        let role = match entry.role.as_deref().unwrap_or("user") {
            "user" => "user",
            "model" => "assistant",
            "system" => "system",
            other => return Err(format!("unsupported Gemini role '{other}'")),
        };
        let joined: String = entry
            .parts
            .iter()
            .map(|p| p.text.as_str())
            .collect::<Vec<_>>()
            .join("\n");
        messages.push(OpenAiChatMessage {
            role: role.to_string(),
            content: joined,
        });
    }

    let mut temperature = None;
    let mut max_tokens = None;
    let mut top_p = None;
    if let Some(cfg) = &req.generation_config {
        if let Some(t) = cfg.temperature {
            if !t.is_finite() || !(0.0..=2.0).contains(&t) {
                return Err("temperature must be finite within 0.0..=2.0".to_string());
            }
            temperature = Some(t);
        }
        if let Some(p) = cfg.top_p {
            if !p.is_finite() || !(0.0..=1.0).contains(&p) {
                return Err("top_p must be finite within 0.0..=1.0".to_string());
            }
            top_p = Some(p);
        }
        if let Some(m) = cfg.max_output_tokens {
            if m == 0 {
                return Err("maxOutputTokens must be > 0".to_string());
            }
            max_tokens = Some(m);
        }
    }

    Ok(OpenAiChatRequest {
        model,
        messages,
        temperature,
        max_tokens,
        top_p,
        stream,
    })
}

/// Translates an OpenAI chat response back into Gemini `generateContent` JSON shape (`NTI-99`).
#[must_use]
pub fn openai_to_gemini_response(resp: &OpenAiChatResponse) -> GeminiGenerateContentResponse {
    let finish_reason = match resp.finish_reason.as_str() {
        "stop" => "STOP",
        "length" => "MAX_TOKENS",
        _ => "OTHER",
    };
    GeminiGenerateContentResponse {
        candidates: vec![GeminiCandidate {
            content: GeminiContent {
                role: Some("model".to_string()),
                parts: vec![GeminiPart {
                    text: resp.content.clone(),
                }],
            },
            finish_reason: finish_reason.to_string(),
        }],
        usage_metadata: GeminiUsageMetadata {
            prompt_token_count: resp.prompt_tokens,
            candidates_token_count: resp.completion_tokens,
            total_token_count: resp.prompt_tokens.saturating_add(resp.completion_tokens),
        },
        model_version: resp.model.clone(),
    }
}

/// Request wrapper for `POST /v1/nexus/gemini/translate`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GeminiTranslateRequest {
    pub model_action: String,
    pub request: GeminiGenerateContentRequest,
    #[serde(default)]
    pub sample_openai_response: Option<OpenAiChatResponse>,
}

/// Entry in an OpenRouter model catalog (`NTI-125`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OpenRouterCatalogEntry {
    pub id: String,
    pub context_length: u32,
    pub prompt_price_usd_per_1m: f64,
    pub completion_price_usd_per_1m: f64,
    #[serde(default)]
    pub open_weight_url: Option<String>,
    #[serde(default)]
    pub license: Option<String>,
}

/// Validation report returned by `validate_openrouter_catalog` (`NTI-125`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpenRouterCatalogReport {
    pub valid: bool,
    pub entry_count: usize,
    pub open_weight_count: usize,
    pub errors: Vec<String>,
}

fn validate_open_weight_url(raw: &str) -> Result<(), String> {
    let trimmed = raw.trim();
    let Some(rest) = trimmed.strip_prefix("https://") else {
        return Err("open_weight_url must use https://".to_string());
    };
    if rest.is_empty() || rest.contains('@') || rest.contains('\\') || rest.contains('\0') {
        return Err("open_weight_url contains forbidden characters or credentials".to_string());
    }
    let host_port = rest.split(['/', '?', '#']).next().unwrap_or("");
    let host = host_port
        .split(':')
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    if !OPEN_WEIGHT_HOST_ALLOWLIST.contains(&host.as_str()) {
        return Err(format!("open_weight_url host '{host}' is not allow-listed"));
    }
    Ok(())
}

/// Validates an OpenRouter model catalog snapshot (`NTI-125`).
#[must_use]
pub fn validate_openrouter_catalog(entries: &[OpenRouterCatalogEntry]) -> OpenRouterCatalogReport {
    let mut errors = Vec::new();
    let mut open_weight_count = 0usize;

    if entries.is_empty() || entries.len() > MAX_OPENROUTER_MODELS {
        errors.push(format!(
            "catalog must contain 1..={MAX_OPENROUTER_MODELS} entries"
        ));
    }

    for (idx, entry) in entries.iter().enumerate() {
        let Some((org, model)) = entry.id.split_once('/') else {
            errors.push(format!(
                "entry[{idx}] id '{}' must be 'org/model'",
                entry.id
            ));
            continue;
        };
        if !is_ascii_id(org, 64) || !is_ascii_id(model, 96) || model.contains('/') {
            errors.push(format!(
                "entry[{idx}] id '{}' has invalid characters",
                entry.id
            ));
        }
        if entry.context_length == 0 || entry.context_length > MAX_CONTEXT_LENGTH {
            errors.push(format!(
                "entry[{idx}] context_length {} out of bounds (1..={MAX_CONTEXT_LENGTH})",
                entry.context_length
            ));
        }
        if !entry.prompt_price_usd_per_1m.is_finite()
            || entry.prompt_price_usd_per_1m < 0.0
            || !entry.completion_price_usd_per_1m.is_finite()
            || entry.completion_price_usd_per_1m < 0.0
        {
            errors.push(format!("entry[{idx}] prices must be finite and >= 0.0"));
        }
        if let Some(url) = &entry.open_weight_url {
            match validate_open_weight_url(url) {
                Ok(()) => open_weight_count += 1,
                Err(msg) => errors.push(format!("entry[{idx}] {msg}")),
            }
        }
    }

    OpenRouterCatalogReport {
        valid: errors.is_empty(),
        entry_count: entries.len(),
        open_weight_count,
        errors,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn engine_info_matches_alr1_schema_fields() {
        let info = build_native_engine_info();
        assert_eq!(info.name, "nexus-runtime");
        assert_eq!(info.language, "rust");
        assert!(!info.devices.is_empty());
        assert!(info.model_formats.iter().any(|f| f == "nexus-v1"));
        assert!(info.model_formats.iter().any(|f| f == "lmstudio"));
        assert!(info.capabilities.streaming && info.capabilities.umfs_v1);
    }

    #[test]
    fn benchmark_tagger_labels_native_vs_alternative() {
        let native = tag_benchmark_matrix_entry(&BenchmarkMatrixInput {
            engine_id: "nexus-runtime".to_string(),
            model_format: "nexus-v1".to_string(),
            device: "cpu".to_string(),
            prompt_set_id: "core-v1".to_string(),
            tokens_per_sec: 42.5,
            ttft_ms: 120.0,
        })
        .expect("native");
        assert_eq!(native.label, EngineOrigin::Native);

        let alt = tag_benchmark_matrix_entry(&BenchmarkMatrixInput {
            engine_id: "ollama".to_string(),
            model_format: "gguf".to_string(),
            device: "cpu".to_string(),
            prompt_set_id: "core-v1".to_string(),
            tokens_per_sec: 39.0,
            ttft_ms: 150.0,
        })
        .expect("alt");
        assert_eq!(alt.label, EngineOrigin::Alternative);
    }

    #[test]
    fn gemini_roundtrip_translates_request_and_response() {
        let openai_req = gemini_to_openai_request(
            "gemini-2.0-flash:generateContent",
            &GeminiGenerateContentRequest {
                system_instruction: Some(GeminiContent {
                    role: None,
                    parts: vec![GeminiPart {
                        text: "Be concise.".to_string(),
                    }],
                }),
                contents: vec![GeminiContent {
                    role: Some("user".to_string()),
                    parts: vec![GeminiPart {
                        text: "Hello".to_string(),
                    }],
                }],
                generation_config: Some(GeminiGenerationConfig {
                    temperature: Some(0.2),
                    max_output_tokens: Some(128),
                    top_p: Some(0.9),
                }),
            },
        )
        .expect("translate");
        assert_eq!(openai_req.model, "gemini-2.0-flash");
        assert!(!openai_req.stream);
        assert_eq!(openai_req.messages.len(), 2);
        assert_eq!(openai_req.messages[0].role, "system");
        assert_eq!(openai_req.max_tokens, Some(128));

        let gemini_resp = openai_to_gemini_response(&OpenAiChatResponse {
            id: "cmpl-1".to_string(),
            model: "gemini-2.0-flash".to_string(),
            content: "Hi!".to_string(),
            finish_reason: "stop".to_string(),
            prompt_tokens: 10,
            completion_tokens: 2,
        });
        assert_eq!(gemini_resp.candidates[0].finish_reason, "STOP");
        assert_eq!(gemini_resp.usage_metadata.total_token_count, 12);
        assert!(parse_gemini_model_action("../bad:generateContent").is_err());
    }

    #[test]
    fn openrouter_catalog_enforces_https_allowlist() {
        let ok = validate_openrouter_catalog(&[OpenRouterCatalogEntry {
            id: "meta-llama/llama-3.3-70b-instruct".to_string(),
            context_length: 131_072,
            prompt_price_usd_per_1m: 0.12,
            completion_price_usd_per_1m: 0.30,
            open_weight_url: Some("https://huggingface.co/meta-llama/Llama-3.3-70B".to_string()),
            license: Some("llama3.3".to_string()),
        }]);
        assert!(ok.valid);
        assert_eq!(ok.open_weight_count, 1);

        let bad = validate_openrouter_catalog(&[OpenRouterCatalogEntry {
            id: "evil/model".to_string(),
            context_length: 8192,
            prompt_price_usd_per_1m: 0.0,
            completion_price_usd_per_1m: 0.0,
            open_weight_url: Some("http://127.0.0.1:9000/weights".to_string()),
            license: None,
        }]);
        assert!(!bad.valid);
    }
}
