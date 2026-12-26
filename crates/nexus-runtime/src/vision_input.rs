// =============================================================================
// File: crates/nexus-runtime/src/vision_input.rs
// Purpose: Turns the pictures, sounds and short videos a chat request carries
//          into what a model's native encoders take: RGB8 images, 16 kHz mono
//          samples, and sampled video frames (RGB8 images as well). Sources:
//          OpenAI `image_url` data URLs, `input_audio` and `input_video` parts,
//          and Ollama `images` base64 strings, each tied to the chat turn it
//          belongs to. Also names the encoder that a chat answer reports.
// Inputs:  Untrusted request strings (data URLs, base64) and the flattened
//          chat messages.
// Outputs: `(ordinal, Rgb)` and `(ordinal, samples)` pairs, where `ordinal`
//          counts non-system messages from 0 - the forms that
//          `NexusEngine::generate_chat_images` and `generate_chat_audio` take.
// Trust boundary: everything here is client input.
// Security controls:
//   - CWE-400 / CWE-409: base64 output is capped per part, the numbers of
//     pictures and clips are capped (`engine::MAX_CHAT_IMAGES`,
//     `MAX_CHAT_AUDIO`), and decoding goes through bounded decoders:
//     `image_codec` (PNG and JPEG; caps sides, pixels and inflated size),
//     `audio_decode` (caps the length) and `video_frames` (caps frames, sides
//     and duration).
//   - CWE-918: remote `http(s)` URLs are never fetched; a vision request that
//     names one is refused with a fixed message.
//   - CWE-209 / CWE-200: refusals are fixed strings, never echo client data.
//   - CWE-20: only the `data:image/png;base64,`, `data:image/jpeg;base64,` and
//     `data:image/jpg;base64,` prefixes are accepted. The decoder then goes by
//     the first bytes, not by the prefix, and takes PNG and JPEG only.
// Dependencies: std, `serde_json` (the video report) and the in-tree decoders
//          named above.
// =============================================================================

use crate::embed_rerank::MAX_IMAGE_PART_BYTES;
use crate::engine::MAX_CHAT_IMAGES;
use crate::error::RuntimeError;
use crate::image_codec::{base64_decode, decode_image_rgb, Rgb};
use crate::tokenizer::ChatMessageInput;

/// The name a chat answer gives as `nexus_vision.encoder` for a picture: the vision encoder that belongs to
/// `projector` (`VisionSpec::projector` in the loaded model's manifest). Ministral 3 uses the Pixtral encoder.
///
/// A projector outside `SUPPORTED_VISION_PROJECTORS` cannot be loaded; for one that is added later without a name
/// here the general name is returned, so the answer never names the encoder of another model.
pub fn vision_encoder_name(projector: &str) -> &'static str {
    match projector {
        "gemma3" => "native gemma3 siglip",
        "idefics3" => "native idefics3 siglip",
        "qwen2vl_merger" => "native qwen2-vl vit",
        "qwen2.5vl_merger" => "native qwen2.5-vl vit",
        "qwen3vl_merger" => "native qwen3-vl vit",
        "pixtral" => "native pixtral vit",
        _ => "native vision encoder",
    }
}

/// The same for sound: the audio encoder that belongs to `projector` (`AudioSpec::projector`).
pub fn audio_encoder_name(projector: &str) -> &'static str {
    match projector {
        "voxtral" => "native voxtral whisper",
        "qwen2a" => "native qwen2-audio whisper",
        "gemma3na" => "native gemma3n usm",
        _ => "native audio encoder",
    }
}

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
            RuntimeError::InvalidInput(
                "an image must be a data:image/png;base64, or data:image/jpeg;base64, URL".into(),
            )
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

/// Decodes the `input_audio` parts of an OpenAI chat request (NRT-8): `parts` are `(message index, base64 sound
/// file)` from `flatten_chat_messages_with_media`. Despite the function's name a part may be WAV, FLAC, MP3, Ogg
/// Vorbis or MP4/M4A AAC (`audio_decode::decode_any_to_mono_16k`). Returns `(ordinal, 16 kHz mono samples)` pairs,
/// the form `NexusEngine::generate_chat_audio` takes. Audio on a system message is refused.
///
/// # Security
/// Base64 output is capped (`MAX_AUDIO_PART_BYTES`); the file goes through a bounded decoder (checked offsets,
/// length cap); refusals are fixed strings (CWE-400, CWE-20, CWE-209).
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
                RuntimeError::InvalidInput(
                    "audio is accepted in user and assistant messages only".into(),
                )
            })?;
            let bytes =
                base64_decode(b64, crate::embed_rerank::MAX_AUDIO_PART_BYTES).map_err(|_| {
                    RuntimeError::InvalidInput(
                        "an audio part is not valid base64 or is too large".into(),
                    )
                })?;
            // WAV, or FLAC/MP3/Ogg Vorbis/MP4 AAC decoded first (UNX-RUN-06, 2026-12-08); bounded either way.
            let pcm = crate::audio_decode::decode_any_to_mono_16k(bytes).map_err(|e| {
                RuntimeError::InvalidInput(format!("an audio part could not be decoded: {e}"))
            })?;
            Ok((ord, pcm.samples))
        })
        .collect()
}

/// Decodes the `input_video` parts of a chat request (UNX-RUN-17) into sampled frames for the vision encoder.
/// `parts` are `(message index, part)` from `flatten_chat_messages_with_media`; `budget` is how many pictures the
/// request may still add ([`MAX_CHAT_IMAGES`] minus its images), shared across its videos in order.
///
/// Returns `(ordinal, frame)` pairs, one note per message index naming the sample times (prepended to that
/// message's text so the model knows the order), and a JSON report per video (format, frames, duration, times).
///
/// # Security
/// Base64 is capped before decoding; the container is sniffed and every size capped in
/// [`crate::video_frames::sample_video`]; the sampling policy is validated by `av.rs` (fps range, frame count,
/// either-or); refusals are fixed strings (CWE-400, CWE-409, CWE-20, CWE-209).
#[allow(clippy::type_complexity)]
pub fn frames_from_video_parts(
    messages: &[ChatMessageInput],
    parts: &[(usize, crate::embed_rerank::InputVideoValue)],
    budget: usize,
) -> Result<
    (
        Vec<(usize, Rgb)>,
        Vec<(usize, String)>,
        Vec<serde_json::Value>,
    ),
    RuntimeError,
> {
    let mut left = budget;
    let (mut frames, mut notes, mut report) = (Vec::new(), Vec::new(), Vec::new());
    for (n, (idx, part)) in parts.iter().enumerate() {
        let ord = non_system_ordinal(messages, *idx).ok_or_else(|| {
            RuntimeError::InvalidInput(
                "video is accepted in user and assistant messages only".into(),
            )
        })?;
        // Split what is left evenly over the remaining videos so the first cannot starve the second.
        let share = left / (parts.len() - n).max(1);
        if share == 0 {
            return Err(RuntimeError::InvalidInput(format!(
                "no room for video frames: at most {MAX_CHAT_IMAGES} pictures per request"
            )));
        }
        let bytes =
            base64_decode(&part.data, crate::video_frames::MAX_VIDEO_BYTES).map_err(|_| {
                RuntimeError::InvalidInput(
                    "a video part is not valid base64 or is too large".into(),
                )
            })?;
        let policy = crate::av::SamplingPolicy {
            fps: part.fps,
            nframes: part.frames,
        };
        let v = crate::video_frames::sample_video(&bytes, policy, share).map_err(|e| {
            RuntimeError::InvalidInput(format!("a video part could not be used: {e}"))
        })?;
        left -= v.frames.len();
        let times: Vec<String> = v.timestamps.iter().map(|t| format!("{t:.1}s")).collect();
        notes.push((
            *idx,
            format!(
                "[Video: {:.1} s long; the {} pictures are its frames, taken at {} in that order.]",
                v.duration_s,
                v.frames.len(),
                times.join(", ")
            ),
        ));
        report.push(serde_json::json!({
            "format": v.format,
            "source_frames": v.source_frames,
            "duration_s": (v.duration_s * 1000.0).round() / 1000.0,
            "sampled": v.frames.len(),
            "timestamps_s": v.timestamps.iter().map(|t| (t * 1000.0).round() / 1000.0).collect::<Vec<_>>(),
            "frame_indices": v.indices,
        }));
        frames.extend(v.frames.into_iter().map(|f| (ord, f)));
    }
    Ok((frames, notes, report))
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

    /// Every encoder that can be loaded has a name of its own, so an answer never names another model's encoder.
    #[test]
    fn every_supported_encoder_has_its_own_name() {
        use nexus_ollama::arch::{SUPPORTED_AUDIO_PROJECTORS, SUPPORTED_VISION_PROJECTORS};
        let mut names = vec![vision_encoder_name("other"), audio_encoder_name("other")];
        names.extend(
            SUPPORTED_VISION_PROJECTORS
                .iter()
                .map(|p| vision_encoder_name(p)),
        );
        names.extend(
            SUPPORTED_AUDIO_PROJECTORS
                .iter()
                .map(|p| audio_encoder_name(p)),
        );
        let total = names.len();
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), total, "{names:?}");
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
        // Not a data URL, wrong MIME, broken base64, not a picture, a JPEG that is cut off after its first bytes.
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
            let err = clips_from_base64_wav(&m, &[(idx, b64.to_string())])
                .unwrap_err()
                .to_string();
            assert!(!err.contains("hello"), "{err}");
        }
        let many: Vec<(usize, String)> = (0..5).map(|_| (1, String::new())).collect();
        assert!(clips_from_base64_wav(&m, &many).is_err());
    }
}
