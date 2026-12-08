// =============================================================================
// File: crates/nexus-runtime/src/vision_input.rs
// Purpose: Turns the pictures (and, NRT-8, the WAV audio parts) a chat request carries into decoded RGB8 images
//          or 16 kHz samples
//          for a model with a native vision encoder (plan stage NRT-1): OpenAI
//          `image_url` data URLs and Ollama `images` base64 strings, each tied
//          to the chat turn it belongs to.
// Inputs:  Untrusted request strings (data URLs, base64) and the flattened
//          chat messages.
// Outputs: `(ordinal, Rgb)` pairs, where `ordinal` counts non-system messages
//          from 0 - the form `NexusEngine::generate_chat_images` takes.
// Trust boundary: everything here is client input.
// Security controls:
//   - CWE-400 / CWE-409: base64 output is capped (`MAX_IMAGE_PART_BYTES`), the
//     picture count is capped (`engine::MAX_CHAT_IMAGES`), and decoding goes
//     through the bounded in-tree PNG decoder (`image_codec`), which caps sides,
//     pixels and inflated size.
//   - CWE-918: remote `http(s)` URLs are never fetched; a vision request that
//     names one is refused with a fixed message.
//   - CWE-209 / CWE-200: refusals are fixed strings, never echo client data.
//   - CWE-20: only `data:image/png;base64,` and `data:image/jpeg;base64,`
//     prefixes are accepted (JPEG is refused by the decoder until supported).
// Dependencies: std only, plus `image_codec` (in-tree).
// =============================================================================

use crate::embed_rerank::MAX_IMAGE_PART_BYTES;
use crate::engine::MAX_CHAT_IMAGES;
use crate::error::RuntimeError;
use crate::image_codec::{base64_decode, decode_image_rgb, Rgb};
use crate::tokenizer::ChatMessageInput;

/// The ordinal (index among non-system messages) of `messages[index]`, or `None` for a system message.
pub fn non_system_ordinal(messages: &[ChatMessageInput], index: usize) -> Option<usize> {
    let m = messages.get(index)?;
    if m.role.eq_ignore_ascii_case("system") {
        return None;
    }
    Some(
        messages[..index]
            .iter()
            .filter(|m| !m.role.eq_ignore_ascii_case("system"))
            .count(),
    )
}

/// Decodes one base64 picture (no data-URL prefix).
pub fn decode_base64_picture(b64: &str) -> Result<Rgb, RuntimeError> {
    let bytes = base64_decode(b64, MAX_IMAGE_PART_BYTES).map_err(|_| {
        RuntimeError::InvalidInput("an image is not valid base64 or is too large".into())
    })?;
    decode_image_rgb(&bytes)
        .map_err(|e| RuntimeError::InvalidInput(format!("an image could not be decoded: {e}")))
}

/// Decodes one `data:image/...;base64,` URL.
pub fn decode_data_url_picture(url: &str) -> Result<Rgb, RuntimeError> {
    let rest = url
        .strip_prefix("data:image/png;base64,")
        .or_else(|| url.strip_prefix("data:image/jpeg;base64,"))
        .or_else(|| url.strip_prefix("data:image/jpg;base64,"))
        .ok_or_else(|| {
            RuntimeError::InvalidInput("an image must be a data:image/png;base64, or data:image/jpeg;base64, URL".into())
        })?;
    decode_base64_picture(rest)
}

/// Decodes the data-URL pictures of an OpenAI chat request: `urls` are `(message index, url)` from
/// `flatten_chat_messages_with_images`. Images on a system message are refused (Gemma 3 puts pictures in user
/// turns only).
pub fn pictures_from_data_urls(
    messages: &[ChatMessageInput],
    urls: &[(usize, String)],
) -> Result<Vec<(usize, Rgb)>, RuntimeError> {
    if urls.len() > MAX_CHAT_IMAGES {
        return Err(RuntimeError::InvalidInput(format!(
            "at most {MAX_CHAT_IMAGES} images are accepted per request"
        )));
    }
    urls.iter()
        .map(|(idx, url)| {
            let ord = non_system_ordinal(messages, *idx).ok_or_else(|| {
                RuntimeError::InvalidInput(
                    "images are accepted in user and assistant messages only".into(),
                )
            })?;
            Ok((ord, decode_data_url_picture(url)?))
        })
        .collect()
}

/// Decodes the `input_audio` parts of an OpenAI chat request (NRT-8): `parts` are `(message index, base64 WAV)`
/// from `flatten_chat_messages_with_media`. Returns `(ordinal, 16 kHz mono samples)` pairs, the form
/// `NexusEngine::generate_chat_audio` takes. Audio on a system message is refused.
///
/// # Security
/// Base64 output is capped (`MAX_AUDIO_PART_BYTES`); the WAV goes through the bounded in-tree decoder (checked
/// offsets, length cap); refusals are fixed strings (CWE-400, CWE-20, CWE-209).
pub fn clips_from_base64_wav(
    messages: &[ChatMessageInput],
    parts: &[(usize, String)],
) -> Result<Vec<(usize, Vec<f32>)>, RuntimeError> {
    if parts.len() > crate::engine::MAX_CHAT_AUDIO {
        return Err(RuntimeError::InvalidInput(format!(
            "at most {} audio clips are accepted per request",
            crate::engine::MAX_CHAT_AUDIO
        )));
    }
    parts
        .iter()
        .map(|(idx, b64)| {
            let ord = non_system_ordinal(messages, *idx).ok_or_else(|| {
                RuntimeError::InvalidInput("audio is accepted in user and assistant messages only".into())
            })?;
            let bytes = base64_decode(b64, crate::embed_rerank::MAX_AUDIO_PART_BYTES)
                .map_err(|_| RuntimeError::InvalidInput("an audio part is not valid base64 or is too large".into()))?;
            // WAV, or FLAC/MP3/Ogg Vorbis/MP4 AAC decoded first (UNX-RUN-06, 2026-12-08); bounded either way.
            let pcm = crate::audio_decode::decode_any_to_mono_16k(bytes)
                .map_err(|e| RuntimeError::InvalidInput(format!("an audio part could not be decoded: {e}")))?;
            Ok((ord, pcm.samples))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn msg(role: &str) -> ChatMessageInput {
        ChatMessageInput {
            role: role.into(),
            content: String::new(),
        }
    }

    #[test]
    fn ordinals_skip_system_messages() {
        let m = [msg("system"), msg("user"), msg("assistant"), msg("user")];
        assert_eq!(non_system_ordinal(&m, 0), None);
        assert_eq!(non_system_ordinal(&m, 1), Some(0));
        assert_eq!(non_system_ordinal(&m, 3), Some(2));
        assert_eq!(non_system_ordinal(&m, 9), None);
    }

    #[test]
    fn hostile_pictures_are_refused_with_fixed_messages() {
        // Not a data URL, wrong MIME, broken base64, not a picture, a JPEG (not supported yet).
        for url in [
            "https://example.invalid/a.png",
            "data:text/plain;base64,aGVsbG8=",
            "data:image/png;base64,@@@",
            "data:image/png;base64,aGVsbG8=",
            "data:image/jpeg;base64,/9j/4AAQ",
        ] {
            let err = decode_data_url_picture(url).unwrap_err().to_string();
            assert!(
                !err.contains("example.invalid") && !err.contains("hello"),
                "{err}"
            );
        }
        let m = [msg("user")];
        let many: Vec<(usize, String)> = (0..9)
            .map(|_| (0, "data:image/png;base64,".to_string()))
            .collect();
        assert!(pictures_from_data_urls(&m, &many).is_err());
    }

    /// NRT-8: broken base64, a non-WAV payload, audio on a system message and too many clips are refused with
    /// fixed messages.
    #[test]
    fn hostile_audio_is_refused() {
        let m = [msg("system"), msg("user")];
        for (idx, b64) in [(1usize, "@@@"), (1, "aGVsbG8="), (0, "UklGRg==")] {
            let err = clips_from_base64_wav(&m, &[(idx, b64.to_string())]).unwrap_err().to_string();
            assert!(!err.contains("hello"), "{err}");
        }
        let many: Vec<(usize, String)> = (0..5).map(|_| (1, String::new())).collect();
        assert!(clips_from_base64_wav(&m, &many).is_err());
    }
}
