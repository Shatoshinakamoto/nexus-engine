//! `UNX-RUN-06`: the speech backend contract - transcription, translation,
//! synthesis, voice activity, and the published metrics.
//!
//! Security: NIST SP 800-53 AC-3, SI-10, CWE-20, CWE-400 (consent-gated voice cloning, bounded WER/CER comparisons).
//!
//! The speech backend is the catalog's `whisper-piper-isolated` worker
//! (`UNX-D6`: user-installed, isolated), so the decode stays outside the
//! bundled runtime like `UNX-RUN-05`. This module owns the contract as
//! data the runtime serves and checks:
//!
//! - the **task contract**: the backend's declared tasks, each mapped to
//!   the conformance decider that rules it (the `UNX-QA-03` `text-to-speech`
//!   suite, the `UNX-API-07` OpenAI-shape route contracts, the worker
//!   dialect) with the honest when-it-passes wording;
//! - the **worker dialect**: the wire contract toward the whisper.cpp-style
//!   worker (`POST /inference`, multipart `file`/`language`/`response_format`,
//!   the `{"text": ...}` answer) and the Piper ONNX+JSON voice pair the
//!   detection layer already reads (`UNX-FMT-14`'s wave-2 readers) - all
//!   declared, never executed here;
//! - the **published metrics** (`QA-04` shares them): WER and CER computed
//!   as bounded Levenshtein ratios over supplied reference/hypothesis pairs
//!   (real arithmetic, runnable today), RTF and time-to-first-audio as
//!   declared formulas measured when a backend runs. Publication carries
//!   the hardware and settings fields; empty until a real run.
//!
//! Nothing here decodes audio: every byte-level path is a named refusal
//! until an isolated backend serves it, and voice cloning is refused
//! without a consent record (`UNX-D10`, `UNX-SEC-15`) even when a backend
//! exists.

use serde::Serialize;
use serde_json::json;

/// The speech backend (`whisper-piper-isolated` in the catalog).
pub const SPEECH_BACKEND_ID: &str = "whisper-piper-isolated";

/// Most tokens one WER comparison may carry per side (`CWE-400`).
pub const MAX_COMPARISON_TOKENS: usize = 4096;
/// Most characters one CER comparison may carry per side (`CWE-400`).
pub const MAX_COMPARISON_CHARS: usize = 65536;
/// Most pairs one scoring request may carry.
pub const MAX_SCORE_PAIRS: usize = 512;

// =============================================================================
// 1. The task contract and its conformance mapping
// =============================================================================

/// One declared speech task with its conformance decider.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SpeechTask {
    /// The task, as the backend catalog names it.
    pub task: &'static str,
    /// The OpenAI-shape route the runtime serves for it (`UNX-API-07`;
    /// empty when the task has no client-facing route).
    pub route: &'static str,
    /// What decides conformance (`UNX-QA-03` suite or the API-07 contract).
    pub decider: &'static str,
    /// The decider's kind, matching `scripts/conformance-suite.py` when it
    /// is a suite.
    pub kind: &'static str,
    /// The honest when-it-passes wording.
    pub when_it_passes: &'static str,
}

/// The declared speech tasks, in contract order.
pub fn speech_tasks() -> &'static [SpeechTask] {
    static TASKS: &[SpeechTask] = &[
        SpeechTask {
            task: "speech-to-text",
            route: "POST /v1/audio/transcriptions",
            decider: "api07-route-contract + worker-dialect fixtures",
            kind: "route-contract",
            when_it_passes: "the route contract passes today (shapes, caps, named refusals); transcription quality conformance passes when the isolated STT engine runs",
        },
        SpeechTask {
            task: "audio-translation",
            route: "POST /v1/audio/translations",
            decider: "api07-route-contract + worker-dialect fixtures",
            kind: "route-contract",
            when_it_passes: "the route contract passes today; translation conformance passes when the isolated engine runs (translates to English, per the OpenAI shape)",
        },
        SpeechTask {
            task: "text-to-speech",
            route: "POST /v1/audio/speech",
            decider: "conformance suite text-to-speech",
            kind: "declared",
            when_it_passes: "the declared-surface suite passes today (catalog + generation-schema support); synthesis conformance passes when the isolated TTS engine runs",
        },
        SpeechTask {
            task: "voice-activity-detection",
            route: "",
            decider: "worker-dialect fixtures (the vad field)",
            kind: "worker-dialect",
            when_it_passes: "the dialect contract is declared and fixture-tested; detection conformance passes when the worker serves it",
        },
        SpeechTask {
            task: "voice-cloning",
            route: "",
            decider: "consent gate (a written consent record)",
            kind: "consent-gated",
            when_it_passes: "refused without a written per-person per-purpose consent record even when a backend exists; passes only with the record and the backend",
        },
    ];
    TASKS
}

/// The worker dialect, as data: what the runtime sends and expects toward
/// the whisper.cpp-style worker. The worker is a user-installed isolated
/// process (`UNX-D6`); the runtime never spawns one here.
pub fn worker_dialect() -> serde_json::Value {
    json!({
        "stt": {
            "worker_endpoint": "POST /inference (whisper.cpp server convention)",
            "request_fields": {
                "file": "multipart audio part (required)",
                "language": "ISO 639-1 code or 'auto' (optional)",
                "response_format": "json | text | srt | verbose_json | vtt (optional, default json)",
                "timestamp_granularities[]": "word | segment (optional, with verbose_json)",
                "temperature": "float (optional)",
                "temperature_inc": "float (optional)",
                "vad": "bool (optional, voice-activity-detection gate)"
            },
            "response": { "text": "the transcription" },
            "health": "GET /health",
            "note": "the worker's own binary is digest-pinned at install; the dialect is declared so a conformant worker can be verified, not so one is spawned here",
        },
        "tts": {
            "voice_model": "Piper ONNX + <voice>.onnx.json sidecar (read with size limits)",
            "request": "text + voice id + optional length scale (the neutral mapping of the OpenAI speech shape)",
            "output": "WAV samples streamed to the caller",
        },
        "openai_shapes_served": [
            "POST /v1/audio/transcriptions (multipart file+model+language+response_format, 25 MiB cap)",
            "POST /v1/audio/translations (same shape, output in English)",
            "POST /v1/audio/speech (JSON model+input+voice+response_format+speed)"
        ],
    })
}

// =============================================================================
// 2. The published metrics (WER / CER computed, RTF / TTFA declared)
// =============================================================================

/// One published speech metric with its definition and status.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SpeechMetric {
    pub id: &'static str,
    pub definition: &'static str,
    /// `computed` (the runtime computes it from supplied data) or
    /// `measured-at-runtime` (needs a running backend and hardware).
    pub status: &'static str,
    /// What a publication must record with the number (`QA-04`).
    pub publication: &'static str,
}

/// The published metrics registry, in contract order.
pub fn metrics_registry() -> &'static [SpeechMetric] {
    static METRICS: &[SpeechMetric] = &[
        SpeechMetric {
            id: "WER",
            definition: "word error rate: Levenshtein distance over the word sequences (substitutions + insertions + deletions) divided by the reference word count; case-insensitive, punctuation stripped",
            status: "computed",
            publication: "published with the sample set id, the hardware and the engine settings",
        },
        SpeechMetric {
            id: "CER",
            definition: "character error rate: Levenshtein distance over the characters divided by the reference character count, on the same normalized text",
            status: "computed",
            publication: "published with the sample set id, the hardware and the engine settings",
        },
        SpeechMetric {
            id: "RTF",
            definition: "real-time factor: processing wall time divided by the audio duration; lower is better, 1.0 is real time",
            status: "measured-at-runtime",
            publication: "published with the hardware and the engine settings when a backend runs",
        },
        SpeechMetric {
            id: "TTFA",
            definition: "time to first audio byte: request receipt to the first output sample, in milliseconds",
            status: "measured-at-runtime",
            publication: "published with the hardware and the engine settings when a backend runs",
        },
    ];
    METRICS
}

/// One scored pair.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ScoredPair {
    pub reference_words: usize,
    pub hypothesis_words: usize,
    pub substitutions: usize,
    pub insertions: usize,
    pub deletions: usize,
    pub wer: f64,
    pub cer: f64,
}

/// Normalizes text for comparison: lowercase, split on non-alphanumeric,
/// drop empties, bounded.
fn normalize_words(text: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut cur = String::new();
    for c in text.chars() {
        if c.is_alphanumeric() {
            cur.push(c.to_ascii_lowercase());
        } else if !cur.is_empty() {
            out.push(std::mem::take(&mut cur));
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    if out.len() > MAX_COMPARISON_TOKENS {
        out.truncate(MAX_COMPARISON_TOKENS);
    }
    out
}

/// Bounded Levenshtein distance with the operation counts (full table,
/// O(n*m) memory, bounded by the caps the callers enforce).
fn levenshtein_counts(a: &[String], b: &[String]) -> (usize, usize, usize, usize) {
    let n = a.len();
    let m = b.len();
    let mut table: Vec<Vec<usize>> = Vec::with_capacity(n + 1);
    table.push((0..=m).collect());
    for i in 1..=n {
        let mut row = vec![0; m + 1];
        row[0] = i;
        for j in 1..=m {
            let cost = if a[i - 1] == b[j - 1] { 0 } else { 1 };
            row[j] = (table[i - 1][j - 1] + cost)
                .min(table[i - 1][j] + 1)
                .min(row[j - 1] + 1);
        }
        table.push(row);
    }
    // Backtrace to split the distance into the operation counts
    // (substitutions, insertions, deletions).
    let (mut i, mut j) = (n, m);
    let mut subs = 0usize;
    let mut ins = 0usize;
    let mut dels = 0usize;
    while i > 0 || j > 0 {
        if i > 0 && j > 0 && table[i][j] == table[i - 1][j - 1] && a[i - 1] == b[j - 1] {
            i -= 1;
            j -= 1;
        } else if i > 0 && j > 0 && table[i][j] == table[i - 1][j - 1] + 1 {
            subs += 1;
            i -= 1;
            j -= 1;
        } else if j > 0 && table[i][j] == table[i][j - 1] + 1 {
            ins += 1;
            j -= 1;
        } else {
            dels += 1;
            i -= 1;
        }
    }
    (table[n][m], subs, ins, dels)
}

/// Scores one reference/hypothesis pair: WER and CER with the operation
/// counts. Refusals are named (`empty-reference`, caps).
pub fn score_pair(reference: &str, hypothesis: &str) -> Result<ScoredPair, String> {
    let ref_words = normalize_words(reference);
    let hyp_words = normalize_words(hypothesis);
    if ref_words.is_empty() {
        return Err("empty-reference".to_string());
    }
    let ref_chars: Vec<String> = {
        let normalized: String = reference
            .chars()
            .filter(|c| c.is_alphanumeric())
            .map(|c| c.to_ascii_lowercase())
            .collect();
        if normalized.chars().count() > MAX_COMPARISON_CHARS {
            return Err(format!(
                "comparison-cap-hit:{}>{}",
                normalized.chars().count(),
                MAX_COMPARISON_CHARS
            ));
        }
        normalized.chars().map(|c| c.to_string()).collect()
    };
    let hyp_chars: Vec<String> = {
        let normalized: String = hypothesis
            .chars()
            .filter(|c| c.is_alphanumeric())
            .map(|c| c.to_ascii_lowercase())
            .collect();
        if normalized.chars().count() > MAX_COMPARISON_CHARS {
            return Err(format!(
                "comparison-cap-hit:{}>{}",
                normalized.chars().count(),
                MAX_COMPARISON_CHARS
            ));
        }
        normalized.chars().map(|c| c.to_string()).collect()
    };
    let (wer_dist, subs, ins, dels) = levenshtein_counts(&ref_words, &hyp_words);
    let (cer_dist, _, _, _) = levenshtein_counts(&ref_chars, &hyp_chars);
    Ok(ScoredPair {
        reference_words: ref_words.len(),
        hypothesis_words: hyp_words.len(),
        substitutions: subs,
        insertions: ins,
        deletions: dels,
        wer: wer_dist as f64 / ref_words.len() as f64,
        cer: cer_dist as f64 / ref_chars.len() as f64,
    })
}

/// Scores a batch of pairs; the aggregate is the mean of the per-pair WERs
/// (the publication states which aggregation it used).
pub fn score_pairs(pairs: &[(String, String)]) -> Result<serde_json::Value, String> {
    if pairs.is_empty() {
        return Err("pairs-empty".to_string());
    }
    if pairs.len() > MAX_SCORE_PAIRS {
        return Err(format!("pairs-cap-hit:{}>{}", pairs.len(), MAX_SCORE_PAIRS));
    }
    let mut scored: Vec<ScoredPair> = Vec::with_capacity(pairs.len());
    for (reference, hypothesis) in pairs {
        scored.push(score_pair(reference, hypothesis)?);
    }
    let mean_wer = scored.iter().map(|s| s.wer).sum::<f64>() / scored.len() as f64;
    let mean_cer = scored.iter().map(|s| s.cer).sum::<f64>() / scored.len() as f64;
    Ok(json!({
        "pairs": scored,
        "aggregate": {
            "aggregation": "mean of per-pair WER (stated per publication)",
            "mean_wer": mean_wer,
            "mean_cer": mean_cer,
            "pair_count": scored.len(),
        },
        "publication_fields": {
            "sample_set": "required in a publication: the public sample set id",
            "hardware": "required in a publication: the machine that produced the numbers",
            "settings": "required in a publication: engine version, model, language, decode flags",
        },
        "status": "computed from supplied pairs; the measured runs publish when a backend and hardware are available",
    }))
}

/// The contract served on `GET /v1/nexus/speech/contract`.
pub fn contract_json() -> serde_json::Value {
    json!({
        "backend_id": SPEECH_BACKEND_ID,
        "tasks": speech_tasks(),
        "worker_dialect": worker_dialect(),
        "metrics": metrics_registry(),
        "decode_status": "the speech backend is user-installed and isolated; byte-level paths are named refusals until one serves them",
    })
}

// =============================================================================
// 3. The transcription and speech request shapes (`UNX-API-07`)
// =============================================================================

/// The OpenAI audio file cap (25 MiB), enforced on the extracted file part.
pub const MAX_AUDIO_UPLOAD_BYTES: u64 = 25 * 1024 * 1024;
/// Most parts one multipart audio upload may carry (`CWE-400`).
pub const MAX_MULTIPART_PARTS: usize = 16;
/// Most bytes one scalar multipart field may hold (`CWE-400`).
pub const MAX_FIELD_BYTES: usize = 512;
/// Most bytes a filename may hold.
pub const MAX_FILENAME_BYTES: usize = 256;
/// Most chunks one WAV header walk may visit.
const MAX_WAV_CHUNKS: usize = 64;

/// One parsed audio upload: the sniffed format, the file bytes, the
/// filename and the scalar multipart fields.
#[derive(Debug, Clone, PartialEq)]
pub struct AudioUpload {
    pub format: &'static str,
    pub filename: Option<String>,
    pub bytes: Vec<u8>,
    /// Scalar fields (`model`, `language`, `response_format`, ...).
    pub fields: std::collections::BTreeMap<String, String>,
}

/// Extracts the multipart boundary from a Content-Type value.
fn multipart_boundary(content_type: &str) -> Result<String, String> {
    let lower = content_type.to_ascii_lowercase();
    if !lower.starts_with("multipart/form-data") {
        return Err("content-type-not-multipart".to_string());
    }
    let idx = lower
        .find("boundary=")
        .ok_or("multipart-boundary-missing")?;
    let raw = content_type[idx + "boundary=".len()..].trim();
    let raw = raw.strip_prefix('"').unwrap_or(raw);
    let raw = raw
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .trim_end_matches('"');
    if raw.is_empty() {
        return Err("multipart-boundary-missing".to_string());
    }
    if raw.len() > 70 {
        return Err("multipart-boundary-too-long".to_string());
    }
    Ok(raw.to_string())
}

/// Reads one `name="..."` or `filename="..."` attribute from a
/// Content-Disposition header line.
fn disposition_attr(line: &str, attr: &str) -> Option<String> {
    let lower = line.to_ascii_lowercase();
    let idx = lower.find(&format!("{attr}=\""))?;
    let rest = &line[idx + attr.len() + 2..];
    let end = rest.find('"')?;
    Some(rest[..end].to_string())
}

/// Parses a multipart audio upload (the OpenAI/whisper.cpp convention:
/// a `file` part plus scalar fields). Bounded: part count, field sizes,
/// filename size, and the total body size are the caller's cap.
pub fn parse_multipart_audio(content_type: &str, body: &[u8]) -> Result<AudioUpload, String> {
    let boundary = multipart_boundary(content_type)?;
    let delimiter = format!("--{boundary}");
    let delim = delimiter.as_bytes();
    // The body is preamble, then delimiter, then parts, then a closing
    // delimiter (`--boundary--`).
    let start = find_sub(body, delim).ok_or("multipart-boundary-missing")?;
    let mut pos = start + delim.len();
    let mut fields = std::collections::BTreeMap::new();
    let mut file: Option<(String, Vec<u8>)> = None;
    let mut parts = 0usize;
    loop {
        if pos + 2 > body.len() {
            return Err("multipart-unterminated".to_string());
        }
        // A closing delimiter ends the body.
        if body[pos] == b'-' && body[pos + 1] == b'-' {
            break;
        }
        // Skip the CRLF after the delimiter.
        if body[pos] == b'\r' && body[pos + 1] == b'\n' {
            pos += 2;
        }
        parts += 1;
        if parts > MAX_MULTIPART_PARTS {
            return Err(format!(
                "multipart-parts-cap-hit:{}>{}",
                parts, MAX_MULTIPART_PARTS
            ));
        }
        // Headers end at the first CRLFCRLF; every conformant part has them.
        let (headers_end, header_block) = match find_sub(&body[pos..], b"\r\n\r\n") {
            Some(off) => (pos + off + 4, &body[pos..pos + off]),
            None => return Err("multipart-part-headers-missing".to_string()),
        };
        let header_text = String::from_utf8_lossy(header_block);
        let name = header_text
            .lines()
            .find_map(|l| disposition_attr(l, "name"))
            .unwrap_or_default();
        let filename = header_text
            .lines()
            .find_map(|l| disposition_attr(l, "filename"))
            .filter(|f| !f.is_empty());
        // Content runs to the next delimiter (its preceding CRLF is the
        // part terminator).
        let next = find_sub(&body[headers_end..], delim).ok_or("multipart-unterminated")?;
        let mut content_end = headers_end + next;
        if content_end >= 2 && &body[content_end - 2..content_end] == b"\r\n" {
            content_end -= 2;
        }
        let content = &body[headers_end..content_end];
        match filename {
            Some(fname) => {
                if file.is_some() {
                    return Err("multiple-file-parts".to_string());
                }
                if fname.len() > MAX_FILENAME_BYTES {
                    return Err(format!(
                        "filename-too-long:{}>{}",
                        fname.len(),
                        MAX_FILENAME_BYTES
                    ));
                }
                file = Some((fname, content.to_vec()));
            }
            None => {
                if content.len() > MAX_FIELD_BYTES {
                    return Err(format!(
                        "field-too-long:{}>{}",
                        name.len() + content.len(),
                        MAX_FIELD_BYTES
                    ));
                }
                let value = String::from_utf8_lossy(content).to_string();
                if name.ends_with("[]") {
                    // A list field comes as several parts with one name (OpenAI `timestamp_granularities[]`). The
                    // number of parts and the size of each one are limited above (CWE-400).
                    let all = fields.entry(name).or_insert_with(String::new);
                    if !all.is_empty() {
                        all.push(',');
                    }
                    all.push_str(&value);
                } else if !name.is_empty() {
                    fields.insert(name, value);
                }
            }
        }
        pos = headers_end + next + delim.len();
    }
    let (filename, bytes) = file.ok_or("file-part-missing")?;
    if bytes.is_empty() {
        return Err("file-part-empty".to_string());
    }
    if bytes.len() as u64 > MAX_AUDIO_UPLOAD_BYTES {
        return Err(format!(
            "audio-too-large:{}>{}",
            bytes.len(),
            MAX_AUDIO_UPLOAD_BYTES
        ));
    }
    let format = sniff_audio(&bytes)?;
    Ok(AudioUpload {
        format,
        filename: Some(filename),
        bytes,
        fields,
    })
}

fn find_sub(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

/// Sniffs the audio container from the bytes (magic only, no decode):
/// WAV, MP3 (ID3 tag or frame sync), OGG, FLAC, WebM (EBML), MP4/M4A
/// (`ftyp`).
pub fn sniff_audio(bytes: &[u8]) -> Result<&'static str, String> {
    if bytes.len() < 12 {
        return Err("audio-too-short".to_string());
    }
    if &bytes[0..4] == b"RIFF" && &bytes[8..12] == b"WAVE" {
        return Ok("wav");
    }
    if &bytes[0..3] == b"ID3" || (bytes[0] == 0xFF && (bytes[1] & 0xE0) == 0xE0) {
        return Ok("mp3");
    }
    if &bytes[0..4] == b"OggS" {
        return Ok("ogg");
    }
    if &bytes[0..4] == b"fLaC" {
        return Ok("flac");
    }
    if bytes[0..4] == [0x1A, 0x45, 0xDF, 0xA3] {
        return Ok("webm");
    }
    if &bytes[4..8] == b"ftyp" {
        return Ok("mp4");
    }
    Err("unknown-audio-format".to_string())
}

/// The WAV duration estimate from the header (`data` size / `fmt`
/// byte rate). `None` when the header is incomplete or the byte rate is
/// zero - never a guess.
pub fn wav_duration_secs(bytes: &[u8]) -> Option<f64> {
    if bytes.len() < 12 || &bytes[0..4] != b"RIFF" || &bytes[8..12] != b"WAVE" {
        return None;
    }
    let mut pos = 12usize;
    let mut byte_rate: Option<u32> = None;
    let mut data_size: Option<u32> = None;
    for _ in 0..MAX_WAV_CHUNKS {
        if pos + 8 > bytes.len() {
            break;
        }
        let id = &bytes[pos..pos + 4];
        let size = u32::from_le_bytes([
            bytes[pos + 4],
            bytes[pos + 5],
            bytes[pos + 6],
            bytes[pos + 7],
        ]) as usize;
        let payload = pos + 8;
        if id == b"fmt " && size >= 16 && payload + size <= bytes.len() {
            byte_rate = Some(u32::from_le_bytes([
                bytes[payload + 8],
                bytes[payload + 9],
                bytes[payload + 10],
                bytes[payload + 11],
            ]));
        } else if id == b"data" {
            // The declared size may exceed the actual payload (streamed
            // writers); clamp to what is present.
            let available = bytes.len().saturating_sub(payload);
            data_size = Some(size.min(available) as u32);
            break;
        }
        pos = payload.saturating_add(size);
        if size == 0 {
            break;
        }
    }
    match (byte_rate, data_size) {
        (Some(rate), Some(size)) if rate > 0 => Some(size as f64 / rate as f64),
        _ => None,
    }
}

/// The OpenAI error envelope (the shape existing clients parse).
pub fn openai_error(message: &str, code: &str) -> serde_json::Value {
    json!({
        "error": {
            "message": message,
            "type": "invalid_request_error",
            "param": serde_json::Value::Null,
            "code": code,
        }
    })
}

/// Validates the transcription request fields carried by the multipart
/// upload (`model` required; `language` an ISO 639-1 code or `auto`;
/// `response_format` in the OpenAI set, default `json`).
pub fn validate_transcription_fields(
    fields: &std::collections::BTreeMap<String, String>,
) -> Result<(String, String, String), String> {
    let model = fields
        .get("model")
        .map(|m| m.trim().to_string())
        .filter(|m| !m.is_empty())
        .ok_or("model-required")?;
    let language = fields
        .get("language")
        .map(|l| l.trim().to_ascii_lowercase())
        .unwrap_or_else(|| "auto".to_string());
    if language != "auto"
        && (language.len() != 2 || !language.chars().all(|c| c.is_ascii_alphabetic()))
    {
        return Err(format!("language-unsupported:{language}"));
    }
    let response_format = fields
        .get("response_format")
        .map(|r| r.trim().to_ascii_lowercase())
        .unwrap_or_else(|| "json".to_string());
    if !["json", "text", "srt", "verbose_json", "vtt"].contains(&response_format.as_str()) {
        return Err(format!("response-format-unsupported:{response_format}"));
    }
    Ok((model, language, response_format))
}

/// Whether the client wants a time for every word (`timestamp_granularities[]`, DSV-50). `segment` is always given
/// with `verbose_json`, so it changes nothing.
///
/// # Errors
/// An unknown value, or `word` without `verbose_json`, the only answer with room for the words.
pub fn wants_words(
    fields: &std::collections::BTreeMap<String, String>,
    response_format: &str,
) -> Result<bool, String> {
    let Some(list) = fields
        .get("timestamp_granularities[]")
        .or_else(|| fields.get("timestamp_granularities"))
    else {
        return Ok(false);
    };
    let mut word = false;
    for g in list.split(',').map(str::trim) {
        match g {
            "word" => word = true,
            "segment" => {}
            _ => return Err("timestamp-granularity-unsupported:use word or segment".into()),
        }
    }
    if response_format != "verbose_json" {
        return Err("timestamp-granularity-unsupported:needs response_format verbose_json".into());
    }
    Ok(word)
}

/// Validates the `POST /v1/audio/speech` body (the OpenAI speech shape).
pub fn validate_speech_request(
    body: &serde_json::Value,
) -> Result<(String, String, String, f64), String> {
    let obj = body.as_object().ok_or("request-must-be-an-object")?;
    let model = obj
        .get("model")
        .and_then(serde_json::Value::as_str)
        .map(|m| m.trim().to_string())
        .filter(|m| !m.is_empty())
        .ok_or("model-required")?;
    let input = obj
        .get("input")
        .and_then(serde_json::Value::as_str)
        .ok_or("input-required")?;
    if input.trim().is_empty() {
        return Err("input-empty".to_string());
    }
    if input.chars().count() > 4096 {
        return Err(format!("input-too-long:{}>4096", input.chars().count()));
    }
    let voice = obj
        .get("voice")
        .and_then(serde_json::Value::as_str)
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
        .ok_or("voice-required")?;
    let response_format = obj
        .get("response_format")
        .and_then(serde_json::Value::as_str)
        .map(|r| r.trim().to_ascii_lowercase())
        .unwrap_or_else(|| "mp3".to_string());
    if !["mp3", "opus", "aac", "flac", "wav"].contains(&response_format.as_str()) {
        return Err(format!("response-format-unsupported:{response_format}"));
    }
    let speed = obj
        .get("speed")
        .and_then(serde_json::Value::as_f64)
        .unwrap_or(1.0);
    if !(0.25..=4.0).contains(&speed) {
        return Err(format!("speed-unsupported:{speed}"));
    }
    Ok((model, input.to_string(), voice, speed))
}

// =============================================================================
// Tests
// =============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wer_is_the_levenshtein_ratio_with_operation_counts() {
        // Identical text: 0.0 with no edits.
        let s = score_pair("The cat sat on the mat", "The cat sat on the mat").expect("score");
        assert_eq!(s.wer, 0.0);
        assert_eq!(s.cer, 0.0);
        assert_eq!(s.substitutions + s.insertions + s.deletions, 0);
        // One substitution in six words: 1/6.
        let s = score_pair("The cat sat on the mat", "The cat lay on the mat").expect("score");
        assert_eq!(s.reference_words, 6);
        assert_eq!(s.substitutions, 1);
        assert!((s.wer - 1.0 / 6.0).abs() < 1e-6, "{}", s.wer);
        // Case and punctuation do not matter.
        let s = score_pair("The cat sat.", "the CAT SAT").expect("score");
        assert_eq!(s.wer, 0.0);
        // An insertion in three words: 1/3.
        let s = score_pair("hello world again", "hello big world again").expect("score");
        assert_eq!(s.insertions, 1);
        assert!((s.wer - 1.0 / 3.0).abs() < 1e-6);
        // A deletion in four words: 1/4.
        let s = score_pair("hello big world again", "hello world again").expect("score");
        assert_eq!(s.deletions, 1);
        assert!((s.wer - 1.0 / 4.0).abs() < 1e-6);
        // An empty reference is a named refusal.
        assert_eq!(score_pair("", "hello").unwrap_err(), "empty-reference");
    }

    #[test]
    fn cer_is_the_character_ratio() {
        // One character off in "cat" (3 chars): 1/3.
        let s = score_pair("cat", "cap").expect("score");
        assert!((s.cer - 1.0 / 3.0).abs() < 1e-6, "{}", s.cer);
        // WER over a one-word pair equals CER here.
        assert!((s.wer - 1.0).abs() < 1e-6);
    }

    #[test]
    fn batch_scoring_aggregates_and_names_caps() {
        let pairs = vec![
            ("a b c".to_string(), "a b c".to_string()),
            ("a b c".to_string(), "a b x".to_string()),
        ];
        let report = score_pairs(&pairs).expect("report");
        assert_eq!(report["aggregate"]["pair_count"], 2);
        let mean = report["aggregate"]["mean_wer"].as_f64().unwrap();
        assert!((mean - 1.0 / 6.0).abs() < 1e-6, "{mean}");
        assert!(report["publication_fields"]["sample_set"]
            .as_str()
            .unwrap()
            .contains("required in a publication"));
        assert!(score_pairs(&[]).unwrap_err() == "pairs-empty");
        let many: Vec<(String, String)> = (0..MAX_SCORE_PAIRS + 1)
            .map(|i| (format!("w{i}"), format!("w{i}")))
            .collect();
        assert!(score_pairs(&many).unwrap_err().starts_with("pairs-cap-hit"));
    }

    #[test]
    fn word_times_are_asked_for_with_a_list_field() {
        let mut body = Vec::new();
        for g in ["word", "segment"] {
            body.extend_from_slice(
                format!("--b\r\nContent-Disposition: form-data; name=\"timestamp_granularities[]\"\r\n\r\n{g}\r\n")
                    .as_bytes(),
            );
        }
        body.extend_from_slice(b"--b\r\nContent-Disposition: form-data; name=\"file\"; filename=\"a.wav\"\r\n\r\nRIFF\x24\x00\x00\x00WAVEfmt \r\n--b--\r\n");
        let up = parse_multipart_audio("multipart/form-data; boundary=b", &body).unwrap();
        assert_eq!(up.fields["timestamp_granularities[]"], "word,segment");
        assert_eq!(wants_words(&up.fields, "verbose_json"), Ok(true));
        assert!(wants_words(&up.fields, "json").is_err());
        let mut f = std::collections::BTreeMap::new();
        assert_eq!(wants_words(&f, "json"), Ok(false));
        f.insert(
            "timestamp_granularities[]".to_string(),
            "letter".to_string(),
        );
        assert!(wants_words(&f, "verbose_json").is_err());
    }

    #[test]
    fn multipart_audio_parses_the_file_and_fields() {
        let wav: Vec<u8> = b"RIFF\x24\x00\x00\x00WAVEfmt \x10\x00\x00\x00\x01\x00\x01\x00\x80\x3e\x00\x00\x00\x7d\x00\x00\x02\x00\x10\x00data\x04\x00\x00\x00\x01\x00\x02\x00".to_vec();
        let boundary = "testboundary42";
        let mut body: Vec<u8> = Vec::new();
        body.extend(format!("--{boundary}\r\n").as_bytes());
        body.extend(b"Content-Disposition: form-data; name=\"model\"\r\n\r\n");
        body.extend(b"whisper-1\r\n");
        body.extend(format!("--{boundary}\r\n").as_bytes());
        body.extend(b"Content-Disposition: form-data; name=\"language\"\r\n\r\n");
        body.extend(b"en\r\n");
        body.extend(format!("--{boundary}\r\n").as_bytes());
        body.extend(b"Content-Disposition: form-data; name=\"file\"; filename=\"clip.wav\"\r\n");
        body.extend(b"Content-Type: audio/wav\r\n\r\n");
        body.extend(&wav);
        body.extend(format!("\r\n--{boundary}--\r\n").as_bytes());

        let upload =
            parse_multipart_audio(&format!("multipart/form-data; boundary={boundary}"), &body)
                .expect("parses");
        assert_eq!(upload.format, "wav");
        assert_eq!(upload.filename.as_deref(), Some("clip.wav"));
        assert_eq!(upload.bytes, wav);
        assert_eq!(
            upload.fields.get("model").map(String::as_str),
            Some("whisper-1")
        );
        assert_eq!(
            upload.fields.get("language").map(String::as_str),
            Some("en")
        );

        // A missing model is the OpenAI-required refusal.
        let mut body2: Vec<u8> = Vec::new();
        body2.extend(format!("--{boundary}\r\n").as_bytes());
        body2.extend(b"Content-Disposition: form-data; name=\"file\"; filename=\"a.wav\"\r\n\r\n");
        body2.extend(&wav);
        body2.extend(format!("\r\n--{boundary}--\r\n").as_bytes());
        let upload2 =
            parse_multipart_audio(&format!("multipart/form-data; boundary={boundary}"), &body2)
                .expect("parses");
        assert!(validate_transcription_fields(&upload2.fields).unwrap_err() == "model-required");

        // A missing file part is a named refusal.
        let mut body3: Vec<u8> = Vec::new();
        body3.extend(format!("--{boundary}\r\n").as_bytes());
        body3.extend(b"Content-Disposition: form-data; name=\"model\"\r\n\r\n");
        body3.extend(b"m\r\n");
        body3.extend(format!("--{boundary}--\r\n").as_bytes());
        assert!(parse_multipart_audio(
            &format!("multipart/form-data; boundary={boundary}"),
            &body3
        )
        .unwrap_err()
        .contains("file-part-missing"));
        // Unterminated multipart is refused.
        assert!(
            parse_multipart_audio(&format!("multipart/form-data; boundary={boundary}"), b"--")
                .unwrap_err()
                .contains("multipart-boundary-missing")
        );
    }

    #[test]
    fn audio_sniffing_and_wav_duration_are_header_math() {
        assert_eq!(sniff_audio(b"RIFF\x24\x00\x00\x00WAVEfmt ").unwrap(), "wav");
        assert_eq!(
            sniff_audio(b"ID3\x03\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00").unwrap(),
            "mp3"
        );
        assert_eq!(
            sniff_audio(b"OggS\x00\x02\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00").unwrap(),
            "ogg"
        );
        assert_eq!(
            sniff_audio(b"fLaC\x00\x00\x00\x22\x00\x00\x00\x00\x00\x00\x00\x00").unwrap(),
            "flac"
        );
        assert_eq!(
            sniff_audio(&[0x1A, 0x45, 0xDF, 0xA3, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]),
            Ok("webm")
        );
        assert_eq!(
            sniff_audio(b"\x00\x00\x00\x18ftypm4a\x00\x00\x00\x00").unwrap(),
            "mp4"
        );
        assert!(sniff_audio(b"just some text!!").is_err());

        // A 1-second 16-bit mono WAV at 16 kHz: byte rate 32000, data 32000.
        let mut wav: Vec<u8> = Vec::new();
        wav.extend(b"RIFF");
        wav.extend(&0x00000000u32.to_le_bytes());
        wav.extend(b"WAVE");
        wav.extend(b"fmt ");
        wav.extend(&16u32.to_le_bytes());
        wav.extend(&1u16.to_le_bytes()); // PCM
        wav.extend(&1u16.to_le_bytes()); // mono
        wav.extend(&16000u32.to_le_bytes()); // sample rate
        wav.extend(&32000u32.to_le_bytes()); // byte rate
        wav.extend(&2u16.to_le_bytes()); // block align
        wav.extend(&16u16.to_le_bytes()); // bits
        wav.extend(b"data");
        wav.extend(&32000u32.to_le_bytes());
        wav.extend(vec![0u8; 32000]);
        let duration = wav_duration_secs(&wav).expect("duration");
        assert!((duration - 1.0).abs() < 1e-9, "{duration}");
        // A truncated data chunk clamps to what is present.
        let truncated = &wav[..wav.len() - 16000];
        let duration = wav_duration_secs(truncated).expect("duration");
        assert!((duration - 0.5).abs() < 1e-9, "{duration}");
        assert!(wav_duration_secs(b"not a wav at all").is_none());
    }

    #[test]
    fn transcription_fields_and_speech_shapes_are_validated() {
        let mut fields = std::collections::BTreeMap::new();
        fields.insert("model".to_string(), "whisper-1".to_string());
        fields.insert("response_format".to_string(), "vtt".to_string());
        let (model, language, response_format) =
            validate_transcription_fields(&fields).expect("valid");
        assert_eq!(model, "whisper-1");
        assert_eq!(language, "auto");
        assert_eq!(response_format, "vtt");
        // A bad language code is named.
        fields.insert("language".to_string(), "english".to_string());
        assert!(validate_transcription_fields(&fields)
            .unwrap_err()
            .contains("language-unsupported:english"));
        // A bad response format is named.
        fields.remove("language");
        fields.insert("response_format".to_string(), "xml".to_string());
        assert!(validate_transcription_fields(&fields)
            .unwrap_err()
            .contains("response-format-unsupported:xml"));

        // The speech shape: model, input, voice required; speed bounded.
        let body = json!({ "model": "tts-1", "input": "hello", "voice": "alloy" });
        let (model, input, voice, speed) = validate_speech_request(&body).expect("valid");
        assert_eq!(model, "tts-1");
        assert_eq!(input, "hello");
        assert_eq!(voice, "alloy");
        assert!((speed - 1.0).abs() < 1e-9);
        assert!(
            validate_speech_request(&json!({ "input": "hi" })).unwrap_err() == "model-required"
        );
        assert!(
            validate_speech_request(&json!({ "model": "m", "input": "hi" })).unwrap_err()
                == "voice-required"
        );
        assert!(
            validate_speech_request(&json!({ "model": "m", "input": "  ", "voice": "v" }))
                .unwrap_err()
                == "input-empty"
        );
        assert!(validate_speech_request(
            &json!({ "model": "m", "input": "hi", "voice": "v", "speed": 9.0 })
        )
        .unwrap_err()
        .contains("speed-unsupported:9"));
        assert!(validate_speech_request(
            &json!({ "model": "m", "input": "hi", "voice": "v", "response_format": "ogg" })
        )
        .unwrap_err()
        .contains("response-format-unsupported:ogg"));

        // The OpenAI error envelope has the four fields clients parse.
        let err = openai_error("no engine", "backend-unavailable");
        assert_eq!(err["error"]["type"], "invalid_request_error");
        assert_eq!(err["error"]["code"], "backend-unavailable");
        assert!(err["error"]["param"].is_null());
    }

    #[test]
    fn contract_maps_tasks_to_deciders_and_metrics() {
        let contract = contract_json();
        let tasks = contract["tasks"].as_array().unwrap();
        assert_eq!(tasks.len(), 5);
        let tts = tasks
            .iter()
            .find(|t| t["task"] == "text-to-speech")
            .unwrap();
        assert_eq!(tts["kind"], "declared");
        assert!(tts["decider"]
            .as_str()
            .unwrap()
            .contains("conformance suite"));
        let clone = tasks.iter().find(|t| t["task"] == "voice-cloning").unwrap();
        assert_eq!(clone["kind"], "consent-gated");
        assert!(clone["when_it_passes"]
            .as_str()
            .unwrap()
            .contains("consent record"));
        let stt = tasks
            .iter()
            .find(|t| t["task"] == "speech-to-text")
            .unwrap();
        assert!(stt["decider"]
            .as_str()
            .unwrap()
            .contains("api07-route-contract"));
        // The worker dialect declares the whisper.cpp /inference convention.
        let dialect = contract["worker_dialect"]["stt"].as_object().unwrap();
        assert!(dialect["worker_endpoint"]
            .as_str()
            .unwrap()
            .contains("/inference"));
        assert_eq!(
            dialect["request_fields"]["response_format"],
            "json | text | srt | verbose_json | vtt (optional, default json)"
        );
        // The metrics registry carries the computed and the measured ones.
        let metrics = contract["metrics"].as_array().unwrap();
        assert_eq!(metrics.len(), 4);
        assert_eq!(metrics[0]["id"], "WER");
        assert_eq!(metrics[0]["status"], "computed");
        assert_eq!(metrics[2]["id"], "RTF");
        assert_eq!(metrics[2]["status"], "measured-at-runtime");
    }
}
