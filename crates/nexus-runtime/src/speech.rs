//! `UNX-RUN-06`: the speech backend contract - transcription, translation,
//! synthesis, voice activity, and the published metrics.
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
            decider: "UNX-QA-03 suite text-to-speech",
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
            decider: "consent gate (UNX-D10, UNX-SEC-15)",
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
                "temperature": "float (optional)",
                "temperature_inc": "float (optional)",
                "vad": "bool (optional, voice-activity-detection gate)"
            },
            "response": { "text": "the transcription" },
            "health": "GET /health",
            "note": "the worker's own binary is digest-pinned at install (UNX-RUN-23); the dialect is declared so a conformant worker can be verified, not so one is spawned here",
        },
        "tts": {
            "voice_model": "Piper ONNX + <voice>.onnx.json sidecar (read bounded by the wave-2 readers, UNX-FMT-10)",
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
            publication: "published with the sample set id, the hardware and the engine settings (QA-04)",
        },
        SpeechMetric {
            id: "CER",
            definition: "character error rate: Levenshtein distance over the characters divided by the reference character count, on the same normalized text",
            status: "computed",
            publication: "published with the sample set id, the hardware and the engine settings (QA-04)",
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
    pub wer: f32,
    pub cer: f32,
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
            row[j] = (table[i - 1][j - 1] + cost).min(table[i - 1][j] + 1).min(row[j - 1] + 1);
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
            return Err(format!("comparison-cap-hit:{}>{}", normalized.chars().count(), MAX_COMPARISON_CHARS));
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
            return Err(format!("comparison-cap-hit:{}>{}", normalized.chars().count(), MAX_COMPARISON_CHARS));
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
        wer: wer_dist as f32 / ref_words.len() as f32,
        cer: cer_dist as f32 / ref_chars.len() as f32,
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
    let mean_wer = scored.iter().map(|s| s.wer).sum::<f32>() / scored.len() as f32;
    let mean_cer = scored.iter().map(|s| s.cer).sum::<f32>() / scored.len() as f32;
    Ok(json!({
        "pairs": scored,
        "aggregate": {
            "aggregation": "mean of per-pair WER (stated per publication)",
            "mean_wer": mean_wer,
            "mean_cer": mean_cer,
            "pair_count": scored.len(),
        },
        "publication_fields": {
            "sample_set": "required in a publication (QA-04): the public sample set id",
            "hardware": "required in a publication: the machine that produced the numbers",
            "settings": "required in a publication: engine version, model, language, decode flags",
        },
        "status": "computed from supplied pairs; the measured runs publish when a backend and hardware are available (QA-04)",
    }))
}

/// The contract served on `GET /v1/nexus/speech/contract`.
pub fn contract_json() -> serde_json::Value {
    json!({
        "backend_id": SPEECH_BACKEND_ID,
        "tasks": speech_tasks(),
        "worker_dialect": worker_dialect(),
        "metrics": metrics_registry(),
        "decode_status": "the speech backend is user-installed and isolated (UNX-D6); byte-level paths are named refusals until one serves them",
    })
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
        // A deletion: 1/3.
        let s = score_pair("hello big world again", "hello world again").expect("score");
        assert_eq!(s.deletions, 1);
        assert!((s.wer - 1.0 / 3.0).abs() < 1e-6);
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
        assert!(report["publication_fields"]["sample_set"].as_str().unwrap().contains("QA-04"));
        assert!(score_pairs(&[]).unwrap_err() == "pairs-empty");
        let many: Vec<(String, String)> = (0..MAX_SCORE_PAIRS + 1)
            .map(|i| (format!("w{i}"), format!("w{i}")))
            .collect();
        assert!(score_pairs(&many).unwrap_err().starts_with("pairs-cap-hit"));
    }

    #[test]
    fn contract_maps_tasks_to_deciders_and_metrics() {
        let contract = contract_json();
        let tasks = contract["tasks"].as_array().unwrap();
        assert_eq!(tasks.len(), 5);
        let tts = tasks.iter().find(|t| t["task"] == "text-to-speech").unwrap();
        assert_eq!(tts["kind"], "declared");
        assert!(tts["decider"].as_str().unwrap().contains("UNX-QA-03"));
        let clone = tasks.iter().find(|t| t["task"] == "voice-cloning").unwrap();
        assert_eq!(clone["kind"], "consent-gated");
        assert!(clone["when_it_passes"].as_str().unwrap().contains("consent record"));
        let stt = tasks.iter().find(|t| t["task"] == "speech-to-text").unwrap();
        assert!(stt["decider"].as_str().unwrap().contains("api07-route-contract"));
        // The worker dialect declares the whisper.cpp /inference convention.
        let dialect = contract["worker_dialect"]["stt"].as_object().unwrap();
        assert!(dialect["worker_endpoint"].as_str().unwrap().contains("/inference"));
        assert_eq!(dialect["request_fields"]["response_format"], "json | text | srt | verbose_json | vtt (optional, default json)");
        // The metrics registry carries the computed and the measured ones.
        let metrics = contract["metrics"].as_array().unwrap();
        assert_eq!(metrics.len(), 4);
        assert_eq!(metrics[0]["id"], "WER");
        assert_eq!(metrics[0]["status"], "computed");
        assert_eq!(metrics[2]["id"], "RTF");
        assert_eq!(metrics[2]["status"], "measured-at-runtime");
    }
}
