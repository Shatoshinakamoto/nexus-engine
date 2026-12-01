// =============================================================================
// File: crates/nexus-runtime/src/ogec_output.rs
// Purpose: OGEC-3 of docs/roadmap/OMNIMODAL-GENERATIVE-CORTEX-PLAN.md: the
//          envelope every streamed generated chunk travels in, with a
//          timestamp on the clip clock, so players can align audio, text and
//          (later) picture streams without a separate alignment step
//          (spec section 3.4, decision OGEC-D5: timestamps, not a shared
//          scheduler tick).
//
//          The stream is NDJSON (one JSON object per line):
//            {"type":"start", "stream":"audio", "sample_rate":..,
//             "format":"pcm_s16le", "ai_generated":true, ...}
//            {"type":"chunk", "seq":n, "t_ms":.., "sample_offset":..,
//             "samples":.., "elapsed_ms":.., "last":bool, "pcm_base64":".."}
//            {"type":"done", ...}  or  {"type":"error", "error":".."}
//          `t_ms` is the chunk's start on the clip clock
//          (`sample_offset * 1000 / sample_rate`); `seq` counts from 0 with no gaps.
// Inputs:  `AudioChunk`s produced in process by `audio_musicgen_candle.rs`.
// Outputs: JSON lines (strings ending in '\n').
// Security controls:
//   - EU AI Act Art. 50 / OGEC-SR-5: the start line labels the stream as
//     AI-generated; the stored, signed WAV (provenance mark) is announced in
//     the done line. Raw PCM chunks carry no embedded mark (documented
//     accepted risk in docs/SECURITY-LOG.md).
//   - CWE-400: chunks are built from bounded `AudioChunk`s; no user data is
//     interpolated into JSON by hand (serde_json escapes everything, CWE-116).
//   - No prompt text in any line (CWE-532).
// Dependencies: serde_json, the crate's base64 encoder.
// =============================================================================

use crate::audio_musicgen_candle::AudioChunk;

/// Little-endian 16-bit PCM bytes of `samples`.
pub fn pcm_s16le(samples: &[i16]) -> Vec<u8> {
    let mut b = Vec::with_capacity(samples.len() * 2);
    for s in samples {
        b.extend_from_slice(&s.to_le_bytes());
    }
    b
}

/// Clip-clock time in ms of a sample offset.
pub fn clip_ms(sample_offset: usize, sample_rate: u32) -> f64 {
    sample_offset as f64 * 1000.0 / sample_rate as f64
}

fn line(v: serde_json::Value) -> String {
    let mut s = v.to_string();
    s.push('\n');
    s
}

/// The first line of an audio stream.
pub fn audio_start_line(sample_rate: u32, seed: u64, model: &str, checked_by: &[String]) -> String {
    line(serde_json::json!({
        "type": "start",
        "stream": "audio",
        "format": "pcm_s16le",
        "channels": 1,
        "sample_rate": sample_rate,
        "seed": seed,
        "model": model,
        // SECURITY: machine-readable AI-generated label on the stream itself.
        "ai_generated": true,
        "gate": { "checked_by": checked_by, "stages": ["prompt"] },
    }))
}

/// One audio chunk line. `seq` is the 0-based chunk number.
pub fn audio_chunk_line(seq: u64, c: &AudioChunk, sample_rate: u32) -> String {
    line(serde_json::json!({
        "type": "chunk",
        "seq": seq,
        "t_ms": clip_ms(c.sample_offset, sample_rate),
        "sample_offset": c.sample_offset,
        "samples": c.samples.len(),
        "elapsed_ms": (c.elapsed_ms * 10.0).round() / 10.0,
        "last": c.last,
        "pcm_base64": crate::image_produce::base64_encode(&pcm_s16le(&c.samples)),
    }))
}

/// The final line after a complete stream: the stored, marked output.
pub fn done_line(output: serde_json::Value, report: serde_json::Value) -> String {
    line(serde_json::json!({ "type": "done", "output": output, "report": report }))
}

/// A final error line (named refusal, never internals).
pub fn error_line(reason: &str) -> String {
    line(serde_json::json!({ "type": "error", "error": reason }))
}

/// Checks a sequence of chunk lines for the stream contract: `seq` 0..n with
/// no gaps, `sample_offset` contiguous (each starts where the last ended),
/// `t_ms` non-decreasing and only the final chunk marked `last`. Returns the
/// total sample count. Used by tests and by clients that want to verify.
pub fn check_audio_chunks(lines: &[serde_json::Value]) -> Result<usize, String> {
    let mut next_offset = 0usize;
    let mut last_t = -1.0f64;
    for (i, v) in lines.iter().enumerate() {
        let seq = v["seq"].as_u64().ok_or("seq-missing")?;
        if seq != i as u64 {
            return Err(format!("seq-gap-at-{i}"));
        }
        let off = v["sample_offset"].as_u64().ok_or("offset-missing")? as usize;
        if off != next_offset {
            return Err(format!("offset-gap-at-{i}"));
        }
        let t = v["t_ms"].as_f64().ok_or("t-missing")?;
        if t < last_t {
            return Err(format!("time-backwards-at-{i}"));
        }
        last_t = t;
        next_offset = off + v["samples"].as_u64().ok_or("samples-missing")? as usize;
        let is_last = v["last"].as_bool().ok_or("last-missing")?;
        if is_last != (i + 1 == lines.len()) {
            return Err(format!("last-flag-at-{i}"));
        }
    }
    Ok(next_offset)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn chunk(off: usize, n: usize, last: bool) -> AudioChunk {
        AudioChunk {
            first_frame: off / 640,
            sample_offset: off,
            samples: vec![1i16; n],
            elapsed_ms: 1.0,
            last,
        }
    }

    fn parse(s: &str) -> serde_json::Value {
        assert!(s.ends_with('\n'));
        serde_json::from_str(s.trim_end()).unwrap()
    }

    #[test]
    fn chunk_lines_carry_clip_time_and_pcm() {
        let v = parse(&audio_chunk_line(2, &chunk(32_000, 4, false), 32_000));
        assert_eq!(v["type"], "chunk");
        assert_eq!(v["t_ms"].as_f64().unwrap(), 1000.0);
        assert_eq!(v["samples"], 4);
        // 4 samples of value 1 -> 8 bytes 01 00 01 00 ...
        assert_eq!(v["pcm_base64"], crate::image_produce::base64_encode(&[1, 0, 1, 0, 1, 0, 1, 0]));
    }

    #[test]
    fn start_line_labels_ai_output_and_has_no_prompt() {
        let s = audio_start_line(32_000, 7, "musicgen-small", &["rules".into()]);
        let v = parse(&s);
        assert_eq!(v["ai_generated"], true);
        assert_eq!(v["sample_rate"], 32_000);
        assert!(v.get("prompt").is_none());
    }

    #[test]
    fn contract_check_accepts_contiguous_and_rejects_gaps() {
        let good: Vec<_> = [chunk(0, 640, false), chunk(640, 640, false), chunk(1280, 100, true)]
            .iter()
            .enumerate()
            .map(|(i, c)| parse(&audio_chunk_line(i as u64, c, 32_000)))
            .collect();
        assert_eq!(check_audio_chunks(&good).unwrap(), 1380);
        let gap: Vec<_> = [chunk(0, 640, false), chunk(700, 640, true)]
            .iter()
            .enumerate()
            .map(|(i, c)| parse(&audio_chunk_line(i as u64, c, 32_000)))
            .collect();
        assert_eq!(check_audio_chunks(&gap).unwrap_err(), "offset-gap-at-1");
        let early_last: Vec<_> = [chunk(0, 640, true), chunk(640, 640, true)]
            .iter()
            .enumerate()
            .map(|(i, c)| parse(&audio_chunk_line(i as u64, c, 32_000)))
            .collect();
        assert_eq!(check_audio_chunks(&early_last).unwrap_err(), "last-flag-at-0");
    }

    #[test]
    fn error_line_is_escaped_json() {
        let v = parse(&error_line("bad\"reason\n"));
        assert_eq!(v["error"], "bad\"reason\n");
    }
}
