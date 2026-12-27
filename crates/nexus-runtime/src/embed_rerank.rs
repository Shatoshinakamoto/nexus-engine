// =============================================================================
// File: crates/nexus-runtime/src/embed_rerank.rs
// Purpose: Embeddings, rerank and image parts in chat (`UNX-API-05`). The
//          OpenAI-compatible surface grows additively: existing text-only
//          clients keep the exact request and response shapes they use today,
//          while new clients get `/v1/embeddings`, `/v1/rerank` and typed
//          content parts in `/v1/chat/completions`.
// Security controls:
//   - Bounded work: batch, per-text and per-image caps refuse before any
//     computation (`CWE-400`); everything else flows through the existing
//     body-size cap.
//   - The embedding path is read-only over the already-verified container
//     (`embed_lookup` bounds-checks every row, `CWE-125`/`CWE-190`); no model
//     content is executed.
//   - Picture parts are never fetched, decoded or executed in this file: data
//     URLs are counted (size + declared MIME) and remote URLs are recorded as
//     references. For a model with a vision encoder the chat route hands the
//     data URLs to `vision_input`, which decodes PNG and JPEG with bounds. For
//     any other model nothing is decoded, and the response says that the parts
//     were received but not used (`UNX-G7`). No path or user text is echoed
//     into errors (`CWE-200`).
//   - Embedding-space identity follows `UNX-RUN-26`/`UNX-SR-11`: every
//     response carries the descriptor (model digest, dimension, pooling,
//     prompt variant) so mixed-space vectors can always be detected.
// Honest method note: for an embedding model, rerank scores are cosine
// similarities in the model's embedding space (bi-encoder); a cross-encoder
// reranker model (PRC-14, `NexusEngine::rerank_pair`) scores each pair
// natively instead. The response labels the method so a client is never
// misled (`UNX-G10`).
// Dependencies: `serde`; `backend_protocol` (space descriptor);
// `engine` (`embed_lookup`); `tokenizer` (`ChatMessageInput`).
// =============================================================================

use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::backend_protocol::EmbeddingSpaceDescriptor;
use crate::engine::NexusEngine;
use crate::error::RuntimeError;
use crate::tokenizer::ChatMessageInput;

/// Maximum number of texts in one embeddings/rerank call (`CWE-400`).
pub const MAX_BATCH_TEXTS: usize = 128;
/// Maximum bytes for one text input (`CWE-400`).
pub const MAX_TEXT_BYTES: usize = 32 * 1024;
/// Maximum typed image parts in one chat request (`CWE-400`).
pub const MAX_IMAGE_PARTS: usize = 16;
/// Maximum bytes for one `data:` image part (`CWE-400`). `vision_input` uses the
/// same number as the cap for the decoded base64 of one picture.
pub const MAX_IMAGE_PART_BYTES: usize = 10 * 1024 * 1024;

// =============================================================================
// Typed content parts in chat (`UNX-API-05`)
// =============================================================================

/// One chat message at the API boundary: `content` is either a plain string
/// (every existing client) or an array of typed parts (OpenAI multimodal
/// shape).
///
/// NRT-6: an assistant message may carry OpenAI `tool_calls` with `content: null` (or no content); the calls are
/// rendered into the message text by [`crate::tool_calls::render_history_tool_calls`] so a multi-turn tool loop keeps
/// the model's earlier calls. Extra OpenAI fields (`tool_call_id`, `name`) are accepted and ignored.
#[derive(Debug, Deserialize)]
pub struct ChatMessageCompatInput {
    pub role: String,
    #[serde(default, deserialize_with = "null_content_is_empty")]
    pub content: ChatContentValue,
    /// OpenAI assistant `tool_calls` from the request history (NRT-6).
    #[serde(default)]
    pub tool_calls: Option<Vec<serde_json::Value>>,
}

impl Default for ChatContentValue {
    fn default() -> Self {
        ChatContentValue::Text(String::new())
    }
}

/// `content: null` (OpenAI assistant turns that only call tools) reads as empty text (NRT-6).
fn null_content_is_empty<'de, D>(d: D) -> Result<ChatContentValue, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Ok(Option::<ChatContentValue>::deserialize(d)?.unwrap_or_default())
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
pub enum ChatContentValue {
    Text(String),
    Parts(Vec<ChatPart>),
}

#[derive(Debug, Deserialize)]
pub struct ChatPart {
    /// `"text"` | `"image_url"`; anything else is refused.
    #[serde(rename = "type")]
    pub kind: String,
    #[serde(default)]
    pub text: Option<String>,
    #[serde(default)]
    pub image_url: Option<ImageUrlValue>,
    /// OpenAI `input_audio` part: `{"data": base64, "format": "wav"}` (NRT-8).
    #[serde(default)]
    pub input_audio: Option<InputAudioValue>,
    /// `input_video` part (UNX-RUN-17): `{"data": base64, "format": "gif"|"avi", "fps"?, "frames"?}`.
    #[serde(default)]
    pub input_video: Option<InputVideoValue>,
}

/// `input_video` payload (UNX-RUN-17). `fps` and `frames` are the `av.rs` sampling policy (one or neither).
#[derive(Debug, Clone, Deserialize)]
pub struct InputVideoValue {
    pub data: String,
    #[serde(default)]
    pub format: Option<String>,
    #[serde(default)]
    pub fps: Option<f64>,
    #[serde(default)]
    pub frames: Option<usize>,
}

/// Most video parts one request may carry (`CWE-400`, UNX-RUN-17).
pub const MAX_VIDEO_PARTS: usize = 2;
/// Base64 cap per video part (the decoded cap is `video_frames::MAX_VIDEO_BYTES`).
pub const MAX_VIDEO_PART_BYTES: usize = 64 * 1024 * 1024;

/// OpenAI `input_audio` payload.
#[derive(Debug, Deserialize)]
pub struct InputAudioValue {
    pub data: String,
    #[serde(default)]
    pub format: Option<String>,
}

/// Most audio parts one request may carry (`CWE-400`, NRT-8).
pub const MAX_AUDIO_PARTS: usize = 4;
/// Base64 cap per audio part: 2 minutes of 16-bit 48 kHz stereo WAV is about 23 MB, so 32 MiB of base64.
pub const MAX_AUDIO_PART_BYTES: usize = 32 * 1024 * 1024;

/// OpenAI sends `{"image_url": {"url": ...}}`; a bare string is accepted too.
#[derive(Debug, Deserialize)]
#[serde(untagged)]
pub enum ImageUrlValue {
    Object { url: String },
    Bare(String),
}

/// What the request carried for vision, and what honestly happened with it.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct VisionReport {
    pub image_parts: usize,
    /// Total bytes of `data:` URL payloads (the encoded form, never decoded).
    pub data_url_bytes: u64,
    /// Declared MIME types of the data URLs, in order.
    pub mime_types: Vec<String>,
    /// Remote URLs recorded as references (never fetched).
    pub remote_references: usize,
}

impl VisionReport {
    /// The additive response field, present only when the request carried
    /// image parts - text-only responses keep today's exact shape.
    pub fn response_json(&self) -> Option<serde_json::Value> {
        if self.image_parts == 0 {
            return None;
        }
        Some(json!({
            "image_parts": self.image_parts,
            "status": "received-not-grounded",
            "note": "image parts were received and counted; no vision encoder backend is loaded, so only the text parts were used",
            "data_url_bytes": self.data_url_bytes,
            "mime_types": self.mime_types,
            "remote_references": self.remote_references,
        }))
    }
}

/// Flattens compat messages into the engine's text messages and a vision
/// report. Text parts are joined with `\n` in order; `image_url` parts are
/// counted and refused only when oversized; unknown part types are refused
/// with a fixed message (`CWE-200`).
pub fn flatten_chat_messages(
    msgs: Vec<ChatMessageCompatInput>,
) -> Result<(Vec<ChatMessageInput>, VisionReport), RuntimeError> {
    flatten_chat_messages_with_images(msgs).map(|(m, r, _)| (m, r))
}

/// [`flatten_chat_messages`] that also returns every `data:` URL image part as `(message index, url)`, in order,
/// for a model with a native vision encoder (NRT-1). Remote URLs are never returned (they are not fetched, CWE-918).
#[allow(clippy::type_complexity)]
pub fn flatten_chat_messages_with_images(
    msgs: Vec<ChatMessageCompatInput>,
) -> Result<(Vec<ChatMessageInput>, VisionReport, Vec<(usize, String)>), RuntimeError> {
    let (out, report, data_urls, audio, video) = flatten_chat_messages_with_media(msgs)?;
    // Routes without audio support refuse audio parts instead of silently dropping them (CWE-20).
    if !audio.is_empty() {
        return Err(RuntimeError::InvalidInput(
            "audio parts are not accepted on this route".into(),
        ));
    }
    if !video.is_empty() {
        return Err(RuntimeError::InvalidInput(
            "video parts are not accepted on this route".into(),
        ));
    }
    Ok((out, report, data_urls))
}

/// [`flatten_chat_messages_with_images`] that also returns every `input_audio` part as `(message index, base64
/// WAV)`, in order (NRT-8). Only `wav` is accepted; the payload is not decoded here.
///
/// # Security
/// Part count and base64 size are capped before anything is kept (CWE-400); unknown formats are refused with a
/// fixed message (CWE-20, CWE-200).
#[allow(clippy::type_complexity)]
pub fn flatten_chat_messages_with_media(
    msgs: Vec<ChatMessageCompatInput>,
) -> Result<
    (
        Vec<ChatMessageInput>,
        VisionReport,
        Vec<(usize, String)>,
        Vec<(usize, String)>,
        Vec<(usize, InputVideoValue)>,
    ),
    RuntimeError,
> {
    let mut audio: Vec<(usize, String)> = Vec::new();
    let mut video: Vec<(usize, InputVideoValue)> = Vec::new();
    let mut data_urls: Vec<(usize, String)> = Vec::new();
    let mut report = VisionReport {
        image_parts: 0,
        data_url_bytes: 0,
        mime_types: Vec::new(),
        remote_references: 0,
    };
    let mut out = Vec::with_capacity(msgs.len());
    for m in msgs {
        // SECURITY: `nexus.` roles are internal (the tool-definition carrier, NRT-6); a client may not send them,
        // so it cannot place text where the renderer writes control tokens (CWE-74).
        if crate::tool_calls::is_internal_role(&m.role) {
            return Err(RuntimeError::InvalidInput(
                "unsupported message role".into(),
            ));
        }
        let content = match m.content {
            ChatContentValue::Text(s) => s,
            ChatContentValue::Parts(parts) => {
                let mut texts = Vec::new();
                for p in parts {
                    match p.kind.as_str() {
                        "text" => {
                            let t = p.text.ok_or_else(|| {
                                RuntimeError::InvalidInput(
                                    "a text content part requires the text field".into(),
                                )
                            })?;
                            texts.push(t);
                        }
                        "image_url" => {
                            let url = match p.image_url {
                                Some(ImageUrlValue::Object { url }) => url,
                                Some(ImageUrlValue::Bare(s)) => s,
                                None => {
                                    return Err(RuntimeError::InvalidInput(
                                        "an image_url content part requires the url field".into(),
                                    ))
                                }
                            };
                            if report.image_parts >= MAX_IMAGE_PARTS {
                                return Err(RuntimeError::InvalidInput(format!(
                                    "at most {MAX_IMAGE_PARTS} image parts are accepted per request"
                                )));
                            }
                            if url.len() > MAX_IMAGE_PART_BYTES {
                                return Err(RuntimeError::InvalidInput(format!(
                                    "an image part exceeds the {MAX_IMAGE_PART_BYTES}-byte cap"
                                )));
                            }
                            report.image_parts += 1;
                            if let Some(rest) = url.strip_prefix("data:") {
                                report.data_url_bytes += url.len() as u64;
                                let mime = rest.split(';').next().unwrap_or("").to_string();
                                report.mime_types.push(mime);
                                data_urls.push((out.len(), url));
                            } else if url.starts_with("http://") || url.starts_with("https://") {
                                report.remote_references += 1;
                            } else {
                                return Err(RuntimeError::InvalidInput(
                                    "an image part url must be a data: URL or an http(s) reference"
                                        .into(),
                                ));
                            }
                        }
                        "input_audio" => {
                            let a = p.input_audio.ok_or_else(|| {
                                RuntimeError::InvalidInput(
                                    "an input_audio part requires the input_audio field".into(),
                                )
                            })?;
                            // SECURITY: only formats decoded natively are accepted; anything else is refused by name
                            // (CWE-20). The bytes are sniffed again at decode time, so a wrong label cannot pick a decoder.
                            let fmt = a.format.as_deref().unwrap_or("wav").to_ascii_lowercase();
                            if !matches!(
                                fmt.as_str(),
                                "wav" | "mp3" | "flac" | "ogg" | "m4a" | "mp4"
                            ) {
                                return Err(RuntimeError::InvalidInput(
                                    "audio parts must be wav, mp3, flac, ogg or m4a".into(),
                                ));
                            }
                            // SECURITY: count and size caps before keeping the payload (CWE-400).
                            if audio.len() >= MAX_AUDIO_PARTS {
                                return Err(RuntimeError::InvalidInput(format!(
                                    "at most {MAX_AUDIO_PARTS} audio parts are accepted per request"
                                )));
                            }
                            if a.data.len() > MAX_AUDIO_PART_BYTES {
                                return Err(RuntimeError::InvalidInput(format!(
                                    "an audio part exceeds the {MAX_AUDIO_PART_BYTES}-byte cap"
                                )));
                            }
                            audio.push((out.len(), a.data));
                        }
                        "input_video" => {
                            let v = p.input_video.ok_or_else(|| {
                                RuntimeError::InvalidInput(
                                    "an input_video part requires the input_video field".into(),
                                )
                            })?;
                            // SECURITY: label allow-list (the bytes are sniffed again at decode time), count and
                            // size caps before keeping the payload (CWE-20, CWE-400).
                            let fmt = v.format.as_deref().unwrap_or("gif").to_ascii_lowercase();
                            if !matches!(fmt.as_str(), "gif" | "avi") {
                                return Err(RuntimeError::InvalidInput(
                                    "video parts must be an animated gif or a Motion-JPEG avi"
                                        .into(),
                                ));
                            }
                            if video.len() >= MAX_VIDEO_PARTS {
                                return Err(RuntimeError::InvalidInput(format!(
                                    "at most {MAX_VIDEO_PARTS} video parts are accepted per request"
                                )));
                            }
                            if v.data.len() > MAX_VIDEO_PART_BYTES {
                                return Err(RuntimeError::InvalidInput(format!(
                                    "a video part exceeds the {MAX_VIDEO_PART_BYTES}-byte cap"
                                )));
                            }
                            video.push((out.len(), v));
                        }
                        other => {
                            return Err(RuntimeError::InvalidInput(format!(
                                "unsupported content part type '{}'; the runtime accepts 'text', 'image_url', 'input_audio' and 'input_video'",
                                sanitize_part_label(other)
                            )));
                        }
                    }
                }
                texts.join("\n")
            }
        };
        // NRT-6: an assistant turn's tool calls are written after its text in the form the tool prompt asks for.
        let content =
            crate::tool_calls::append_history_tool_calls(&m.role, content, m.tool_calls.as_deref())
                .map_err(RuntimeError::InvalidInput)?;
        out.push(ChatMessageInput {
            role: m.role,
            content,
        });
    }
    Ok((out, report, data_urls, audio, video))
}

/// A display-safe fragment of an unknown part type for the refusal message:
/// printable ASCII only, truncated (`CWE-117`/`CWE-200`).
fn sanitize_part_label(raw: &str) -> String {
    let mut s: String = raw
        .chars()
        .filter(|c| c.is_ascii_graphic())
        .take(24)
        .collect();
    if s.is_empty() {
        s = "(empty)".to_string();
    }
    s
}

// =============================================================================
// Embeddings over the verified container (`UNX-API-05`, `UNX-RUN-05`)
// =============================================================================

/// One embedded input: the token count used and the mean-pooled,
/// L2-normalised vector.
#[derive(Debug, Clone, PartialEq)]
pub struct EmbeddedText {
    pub tokens: usize,
    pub vector: Vec<f32>,
    /// True when the text was longer than the model reads: the vector stands for its beginning only.
    pub truncated: bool,
}

/// Bytes of each tensor that go into [`sampled_model_digest`].
const DIGEST_SAMPLE_BYTES: usize = 4096;

/// A SHA-256 over the names, shapes, types and sizes of all tensors and the first [`DIGEST_SAMPLE_BYTES`] of each.
///
/// Tells apart two models whose file names no digest, without reading gigabytes for one request. It identifies a
/// model; it does not prove that a file is unchanged (that is `verify_payload_digest`).
fn sampled_model_digest(file: &nexus_ollama::nexus_format::NexusFile) -> String {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(b"nxm-sampled-model-v1");
    for t in &file.manifest().tensors {
        // SECURITY: every field has a fixed or stated length, so two different lists never hash alike (CWE-345).
        h.update((t.name.len() as u64).to_le_bytes());
        h.update(t.name.as_bytes());
        h.update((t.shape.len() as u64).to_le_bytes());
        for d in &t.shape {
            h.update((*d as u64).to_le_bytes());
        }
        h.update(format!("{:?}", t.dtype).as_bytes());
        h.update(t.byte_len.to_le_bytes());
        // An unreadable tensor cannot be loaded either; its description above still counts.
        if let Ok(b) = file.tensor_bytes(t) {
            h.update(&b[..b.len().min(DIGEST_SAMPLE_BYTES)]);
        }
    }
    format!("sampled-{}", hex::encode(h.finalize()))
}

/// The model digest that anchors the embedding space descriptor: the container's recorded source digest when it is
/// pinned, otherwise a digest of the model's own tensors ([`sampled_model_digest`]).
///
/// It used to be the fixed text `unpinned-source`, so two different models of one width shared a space id and a
/// document index could mix their vectors. Indexes built with that id are reported as needing a rebuild.
pub fn model_sha256_for_space(engine: &NexusEngine) -> String {
    match &engine.manifest().source.digest {
        Some(d) => d.strip_prefix("sha256:").unwrap_or(d).to_string(),
        None => sampled_model_digest(engine.file()),
    }
}

/// The embedding space descriptor of this engine for a prompt variant
/// (`UNX-RUN-26`): mean pooling, L2-normalised, dimension from the manifest.
pub fn embedding_space(engine: &NexusEngine, prompt_variant: &str) -> EmbeddingSpaceDescriptor {
    // A real embedding model (NRT-2) names its own pooling and output width; a chat model keeps the token-row space.
    let (dims, pooling) = match engine.embedding_spec() {
        Some(spec) => (engine.embedding_dim(), spec.pooling.as_str()),
        None => (engine.manifest().architecture.hidden_size, "mean"),
    };
    EmbeddingSpaceDescriptor::compute(
        &model_sha256_for_space(engine),
        dims as u32,
        true,
        pooling,
        prompt_variant,
    )
}

/// The text a real embedding model is given for a query or a passage (NRT-2): the prompts from the model cards
/// (EmbeddingGemma `task: search result | query: ` / `title: none | text: `; Qwen3-Embedding's instruction on queries
/// only; nomic-embed-text `search_query: ` / `search_document: `). Other models get the text unchanged. Retrieval quality depends on it; it is part of the embedding space
/// (`prompt_variant` in the descriptor).
pub fn embedding_prompt(engine: &NexusEngine, prompt_variant: &str, text: &str) -> String {
    let family = engine.manifest().architecture.family.as_str();
    match (family, prompt_variant) {
        ("gemma3", "query") => format!("task: search result | query: {text}"),
        ("gemma3", _) => format!("title: none | text: {text}"),
        ("qwen3", "query") => format!(
            "Instruct: Given a web search query, retrieve relevant passages that answer the query\nQuery:{text}"
        ),
        // NRT-2b: nomic-embed-text task prefixes (model card); a text that already names its task (as Ollama clients
        // send it) is left alone. Plain BERT (MiniLM, BGE) takes the raw text.
        ("nomic-bert" | "nomic-bert-moe", _)
            if ["search_query:", "search_document:", "clustering:", "classification:"]
                .iter()
                .any(|p| text.starts_with(p)) =>
        {
            text.to_string()
        }
        ("nomic-bert" | "nomic-bert-moe", "query") => format!("search_query: {text}"),
        ("nomic-bert" | "nomic-bert-moe", _) => format!("search_document: {text}"),
        _ => text.to_string(),
    }
}

/// Mean-pool token embedding rows for every text (`UNX-API-05`). Read-only
/// over the verified container: `embed_lookup` bounds-checks every row. An
/// input with no tokens embeds as the zero vector with token count 0 - an
/// honest unknown direction, never a fabricated one.
pub fn mean_pool_embed(
    engine: &NexusEngine,
    texts: &[&str],
    prompt_variant: &str,
) -> Result<Vec<EmbeddedText>, RuntimeError> {
    if texts.len() > MAX_BATCH_TEXTS {
        return Err(RuntimeError::InvalidInput(format!(
            "at most {MAX_BATCH_TEXTS} inputs are accepted per call"
        )));
    }
    // NRT-2: a real embedding model runs its full forward pass, pooling and projections.
    if engine.embedding_spec().is_some() {
        let mut out = Vec::with_capacity(texts.len());
        for text in texts {
            if text.len() > MAX_TEXT_BYTES {
                return Err(RuntimeError::InvalidInput(format!(
                    "an input exceeds the {MAX_TEXT_BYTES}-byte cap"
                )));
            }
            let prompt = embedding_prompt(engine, prompt_variant, text);
            let (vector, tokens, truncated) = engine.embed_text(&prompt)?;
            out.push(EmbeddedText {
                tokens,
                vector,
                truncated,
            });
        }
        return Ok(out);
    }
    let dim = engine.manifest().architecture.hidden_size;
    let nf = engine.file();
    let tokenizer = engine.tokenizer();
    let mut out = Vec::with_capacity(texts.len());
    for text in texts {
        if text.len() > MAX_TEXT_BYTES {
            return Err(RuntimeError::InvalidInput(format!(
                "an input exceeds the {MAX_TEXT_BYTES}-byte cap"
            )));
        }
        let tokens = tokenizer.encode(text, false);
        let mut acc = vec![0.0f32; dim];
        let mut row = vec![0.0f32; dim];
        let mut used = 0usize;
        for &t in &tokens {
            crate::engine::embed_lookup(nf, t, &mut row)?;
            for (a, r) in acc.iter_mut().zip(row.iter()) {
                *a += *r;
            }
            used += 1;
        }
        if used > 0 {
            for v in acc.iter_mut() {
                *v /= used as f32;
            }
        }
        l2_normalize(&mut acc);
        out.push(EmbeddedText {
            truncated: false,
            tokens: tokens.len(),
            vector: acc,
        });
    }
    Ok(out)
}

/// Cosine similarity of two equal-length vectors; a zero vector scores 0.0.
pub fn cosine(a: &[f32], b: &[f32]) -> Result<f32, RuntimeError> {
    if a.len() != b.len() {
        return Err(RuntimeError::InvalidInput(format!(
            "vector dimensions differ: {} vs {}",
            a.len(),
            b.len()
        )));
    }
    let mut dot = 0.0f32;
    let mut na = 0.0f32;
    let mut nb = 0.0f32;
    for (x, y) in a.iter().zip(b.iter()) {
        dot += x * y;
        na += x * x;
        nb += y * y;
    }
    if na == 0.0 || nb == 0.0 {
        return Ok(0.0);
    }
    Ok(dot / (na.sqrt() * nb.sqrt()))
}

fn l2_normalize(v: &mut [f32]) {
    let n: f32 = v.iter().map(|x| x * x).sum::<f32>().sqrt();
    if n > 0.0 {
        for x in v.iter_mut() {
            *x /= n;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plain_text_messages_flatten_unchanged_and_parts_join_in_order() {
        // Existing clients: string content, byte-identical flattening.
        let msgs = vec![
            ChatMessageCompatInput {
                role: "system".to_string(),
                tool_calls: None,
                content: ChatContentValue::Text("be brief".to_string()),
            },
            ChatMessageCompatInput {
                role: "user".to_string(),
                tool_calls: None,
                content: ChatContentValue::Text("hello".to_string()),
            },
        ];
        let (flat, vision) = flatten_chat_messages(msgs).unwrap();
        assert_eq!(flat.len(), 2);
        assert_eq!(flat[0].content, "be brief");
        assert_eq!(flat[1].content, "hello");
        assert_eq!(vision.image_parts, 0);
        assert!(
            vision.response_json().is_none(),
            "text-only responses keep today's shape"
        );

        // Multimodal: text parts join in order, image parts are recorded.
        let msgs = vec![ChatMessageCompatInput {
            role: "user".to_string(),
            tool_calls: None,
            content: ChatContentValue::Parts(vec![
                ChatPart {
                    kind: "text".to_string(),
                    text: Some("what is in".to_string()),
                    input_audio: None,
                    input_video: None,
                    image_url: None,
                },
                ChatPart {
                    kind: "image_url".to_string(),
                    text: None,
                    input_audio: None,
                    input_video: None,
                    image_url: Some(ImageUrlValue::Object {
                        url: "data:image/png;base64,aGVsbG8=".to_string(),
                    }),
                },
                ChatPart {
                    kind: "text".to_string(),
                    text: Some("this image?".to_string()),
                    input_audio: None,
                    input_video: None,
                    image_url: None,
                },
            ]),
        }];
        let (flat, vision) = flatten_chat_messages(msgs).unwrap();
        assert_eq!(flat[0].content, "what is in\nthis image?");
        assert_eq!(vision.image_parts, 1);
        assert_eq!(vision.mime_types, vec!["image/png".to_string()]);
        assert!(vision.data_url_bytes > 0);
        let v = vision.response_json().expect("the field appears");
        assert_eq!(v["status"], "received-not-grounded");

        // A bare-string image URL and a remote reference are accepted.
        let msgs = vec![ChatMessageCompatInput {
            role: "user".to_string(),
            tool_calls: None,
            content: ChatContentValue::Parts(vec![
                ChatPart {
                    kind: "text".to_string(),
                    text: Some("see this".to_string()),
                    input_audio: None,
                    input_video: None,
                    image_url: None,
                },
                ChatPart {
                    kind: "image_url".to_string(),
                    text: None,
                    input_audio: None,
                    input_video: None,
                    image_url: Some(ImageUrlValue::Bare("https://example.com/i.png".to_string())),
                },
            ]),
        }];
        let (_, vision) = flatten_chat_messages(msgs).unwrap();
        assert_eq!(vision.image_parts, 1);
        assert_eq!(vision.remote_references, 1);
        assert!(vision.mime_types.is_empty());
    }

    #[test]
    fn malformed_parts_are_refused_with_fixed_messages() {
        // Unknown part type.
        let msgs = vec![ChatMessageCompatInput {
            role: "user".to_string(),
            tool_calls: None,
            content: ChatContentValue::Parts(vec![ChatPart {
                kind: "audio".to_string(),
                text: None,
                input_audio: None,
                input_video: None,
                image_url: None,
            }]),
        }];
        let err = flatten_chat_messages(msgs).unwrap_err();
        assert!(err.to_string().contains("unsupported content part type"));
        // A text part without text.
        let msgs = vec![ChatMessageCompatInput {
            role: "user".to_string(),
            tool_calls: None,
            content: ChatContentValue::Parts(vec![ChatPart {
                kind: "text".to_string(),
                text: None,
                input_audio: None,
                input_video: None,
                image_url: None,
            }]),
        }];
        let err = flatten_chat_messages(msgs).unwrap_err();
        assert!(err.to_string().contains("requires the text field"));
        // An image part without a URL.
        let msgs = vec![ChatMessageCompatInput {
            role: "user".to_string(),
            tool_calls: None,
            content: ChatContentValue::Parts(vec![ChatPart {
                kind: "image_url".to_string(),
                text: None,
                input_audio: None,
                input_video: None,
                image_url: None,
            }]),
        }];
        let err = flatten_chat_messages(msgs).unwrap_err();
        assert!(err.to_string().contains("requires the url field"));
        // A foreign URL scheme.
        let msgs = vec![ChatMessageCompatInput {
            role: "user".to_string(),
            tool_calls: None,
            content: ChatContentValue::Parts(vec![ChatPart {
                kind: "image_url".to_string(),
                text: None,
                input_audio: None,
                input_video: None,
                image_url: Some(ImageUrlValue::Bare("file:///etc/passwd".to_string())),
            }]),
        }];
        let err = flatten_chat_messages(msgs).unwrap_err();
        assert!(err
            .to_string()
            .contains("data: URL or an http(s) reference"));
        // Over the part cap.
        let mut parts = Vec::new();
        for _ in 0..=MAX_IMAGE_PARTS {
            parts.push(ChatPart {
                kind: "image_url".to_string(),
                text: None,
                input_audio: None,
                input_video: None,
                image_url: Some(ImageUrlValue::Bare("data:image/png;base64,x".to_string())),
            });
        }
        let msgs = vec![ChatMessageCompatInput {
            role: "user".to_string(),
            tool_calls: None,
            content: ChatContentValue::Parts(parts),
        }];
        let err = flatten_chat_messages(msgs).unwrap_err();
        assert!(err.to_string().contains("image parts are accepted"));
        // Over the size cap.
        let big = format!(
            "data:image/png;base64,{}",
            "A".repeat(MAX_IMAGE_PART_BYTES + 1)
        );
        let msgs = vec![ChatMessageCompatInput {
            role: "user".to_string(),
            tool_calls: None,
            content: ChatContentValue::Parts(vec![ChatPart {
                kind: "image_url".to_string(),
                text: None,
                input_audio: None,
                input_video: None,
                image_url: Some(ImageUrlValue::Bare(big)),
            }]),
        }];
        let err = flatten_chat_messages(msgs).unwrap_err();
        assert!(err.to_string().contains("byte cap"));
    }

    #[test]
    fn cosine_is_one_for_identical_and_zero_for_orthogonal_or_empty() {
        let a = vec![1.0, 0.0];
        assert!((cosine(&a, &a).unwrap() - 1.0).abs() < 1e-6);
        let b = vec![0.0, 1.0];
        assert!(cosine(&a, &b).unwrap().abs() < 1e-6);
        assert_eq!(cosine(&a, &[0.0, 0.0]).unwrap(), 0.0);
        let err = cosine(&a, &[1.0]).unwrap_err();
        assert!(err.to_string().contains("dimensions differ"));
    }

    /// NRT-6: OpenAI multi-turn tool loops send `content: null` with `tool_calls`; the calls become the turn's text.
    #[test]
    fn assistant_tool_calls_with_null_content_are_rendered() {
        let msgs: Vec<ChatMessageCompatInput> = serde_json::from_value(serde_json::json!([
            {"role": "user", "content": "weather in Paris?"},
            {"role": "assistant", "content": null, "tool_calls": [
                {"id": "call_1", "type": "function", "function": {"name": "get_weather", "arguments": "{\"city\":\"Paris\"}"}}
            ]},
            {"role": "tool", "tool_call_id": "call_1", "content": "21 C"},
            {"role": "assistant", "content": "Checking.", "tool_calls": [
                {"id": "call_2", "type": "function", "function": {"name": "get_weather", "arguments": {"city": "Rome"}}}
            ]}
        ]))
        .unwrap();
        let (flat, _) = flatten_chat_messages(msgs).unwrap();
        assert_eq!(flat[1].content, "<tool_call>\n{\"name\": \"get_weather\", \"arguments\": {\"city\": \"Paris\"}}\n</tool_call>");
        assert_eq!(flat[2].content, "21 C");
        assert!(flat[3].content.starts_with("Checking.\n<tool_call>\n"));
        // Only assistant turns may carry calls, and malformed calls are refused.
        for bad in [
            serde_json::json!([{"role": "user", "content": "x", "tool_calls": [{"function": {"name": "f", "arguments": "{}"}}]}]),
            serde_json::json!([{"role": "assistant", "content": null, "tool_calls": [{"function": {"name": "f", "arguments": "[]"}}]}]),
        ] {
            let msgs: Vec<ChatMessageCompatInput> = serde_json::from_value(bad).unwrap();
            assert!(flatten_chat_messages(msgs).is_err());
        }
    }
}
