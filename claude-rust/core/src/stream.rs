//! File: claude-rust/core/src/stream.rs
//!
//! Purpose: helpers for the streaming chat path. An incremental NDJSON decoder for Ollama-style `/api/chat`
//! streams (also accepting `data:` server-sent-event lines), the per-turn "context receipt" parsed from
//! `x-nexus-*` response headers, a filter that keeps only those headers, and the text and counters of one chunk.
//! Port of claude-ui `src/shared/stream.ts`; `tests/parity.rs` feeds both the same chunks and headers.
//! Inputs: text and headers from the loopback proxy (a trusted service, but still bounded).
//! Outputs: parsed JSON objects, a receipt, a filtered header map.
//! Security:
//!  - One NDJSON line may hold at most 1 MiB (counted in UTF-16 units, like the TypeScript decoder); the decoder
//!    refuses to buffer more (CWE-400).
//!  - Lines that are not JSON objects are skipped, never evaluated (CWE-94).
//!  - Only `x-nexus-*` headers pass, at most 32, names up to 64 and values up to 256 characters, so no cookies
//!    or auth headers ever reach the window (CWE-200).
//!
//! Dependencies: serde_json, regex, crate::js.

use regex::Regex;
use serde_json::{json, Map, Value};
use std::sync::LazyLock;

use crate::js::{js_round, js_trim, json_f64, utf16_len, utf16_prefix};

/// Longest single NDJSON line accepted from the proxy.
pub const MAX_LINE_BYTES: usize = 1024 * 1024;

/// Incremental NDJSON decoder.
#[derive(Default)]
pub struct NdjsonDecoder {
    buffer: String,
    /// UTF-16 length of `buffer`, kept up to date so each push costs O(chunk), not O(buffer).
    buffer_units: usize,
}

fn parse_line(line: &str) -> Option<Map<String, Value>> {
    if line.is_empty() {
        return None;
    }
    // Server-sent-events framing ("data: {...}") is accepted too, for the OpenAI route.
    let body = match line.strip_prefix("data:") {
        Some(rest) => js_trim(rest),
        None => line,
    };
    if body == "[DONE]" {
        let mut m = Map::new();
        m.insert("done".into(), Value::Bool(true));
        return Some(m);
    }
    match serde_json::from_str::<Value>(body) {
        Ok(Value::Object(m)) => Some(m),
        _ => None,
    }
}

impl NdjsonDecoder {
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds a chunk of text and returns the complete JSON objects it finished.
    /// @returns Err("Stream line exceeded 1 MiB") when one line grows past MAX_LINE_BYTES.
    pub fn push(&mut self, chunk: &str) -> Result<Vec<Map<String, Value>>, String> {
        let mut out = Vec::new();
        if let Some(last_newline) = chunk.rfind('\n') {
            self.buffer.push_str(&chunk[..last_newline]);
            let complete = std::mem::take(&mut self.buffer);
            for line in complete.split('\n') {
                if let Some(obj) = parse_line(js_trim(line)) {
                    out.push(obj);
                }
            }
            self.buffer = chunk[last_newline + 1..].to_string();
            self.buffer_units = utf16_len(&self.buffer);
        } else {
            self.buffer.push_str(chunk);
            self.buffer_units += utf16_len(chunk);
        }
        // SECURITY: refuse an unbounded partial line instead of growing memory forever (CWE-400).
        if self.buffer_units > MAX_LINE_BYTES {
            self.buffer.clear();
            self.buffer_units = 0;
            return Err("Stream line exceeded 1 MiB".to_string());
        }
        Ok(out)
    }

    /// Returns the last object when the stream ends without a trailing newline.
    pub fn flush(&mut self) -> Vec<Map<String, Value>> {
        let rest = std::mem::take(&mut self.buffer);
        self.buffer_units = 0;
        parse_line(js_trim(&rest)).into_iter().collect()
    }
}

/// Keeps only `x-nexus-*` headers, lower-cased and capped at 256 characters each, at most 32.
pub fn filter_nexus_headers<'a>(
    entries: impl IntoIterator<Item = (&'a str, &'a str)>,
) -> Map<String, Value> {
    let mut out = Map::new();
    let mut count = 0usize;
    for (raw_name, raw_value) in entries {
        let name = raw_name.to_lowercase();
        if !name.starts_with("x-nexus-") || utf16_len(&name) > 64 {
            continue;
        }
        out.insert(name, Value::String(utf16_prefix(raw_value, 256)));
        count += 1;
        if count >= 32 {
            break;
        }
    }
    out
}

static DIGITS: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[0-9]{1,12}$").expect("static pattern"));
static PREFIX_HASH: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[A-Za-z0-9]{1,128}$").expect("static pattern"));
static EXEC_MODE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[A-Za-z0-9 _.:-]{1,64}$").expect("static pattern"));

fn int_header(headers: &Map<String, Value>, name: &str) -> Option<f64> {
    let raw = headers.get(name)?.as_str()?;
    let t = js_trim(raw);
    if !DIGITS.is_match(t) {
        return None;
    }
    t.parse::<f64>().ok()
}

/// What the engine did to one request, from the proxy's response headers.
#[derive(Clone, Debug, PartialEq)]
pub struct Receipt {
    pub original_tokens: Option<f64>,
    pub packed_tokens: Option<f64>,
    pub tokens_saved: Option<f64>,
    pub saved_percent: Option<f64>,
    pub prefix_hash: Option<String>,
    pub execution_mode: Option<String>,
    pub images_deduped: Option<f64>,
}

impl Receipt {
    pub fn to_value(&self) -> Value {
        let n = |v: Option<f64>| v.map(crate::js::number_value).unwrap_or(Value::Null);
        json!({
            "originalTokens": n(self.original_tokens),
            "packedTokens": n(self.packed_tokens),
            "tokensSaved": n(self.tokens_saved),
            "savedPercent": n(self.saved_percent),
            "prefixHash": self.prefix_hash,
            "executionMode": self.execution_mode,
            "imagesDeduped": n(self.images_deduped),
        })
    }
}

/// Builds a Receipt; a missing header becomes null rather than a guessed number.
pub fn parse_receipt(headers: &Map<String, Value>) -> Receipt {
    let original = int_header(headers, "x-nexus-original-tokens");
    let packed = int_header(headers, "x-nexus-packed-tokens");
    let mut saved = int_header(headers, "x-nexus-tokens-saved");
    if saved.is_none() {
        if let (Some(o), Some(p)) = (original, packed) {
            saved = Some((o - p).max(0.0));
        }
    }
    // `originalTokens && ...`: zero means no percentage.
    let saved_percent = match (original, saved) {
        (Some(o), Some(s)) if o != 0.0 => Some(js_round((s / o) * 1000.0) / 10.0),
        _ => None,
    };
    let text = |name: &str, re: &Regex| {
        headers
            .get(name)
            .and_then(Value::as_str)
            .filter(|v| !v.is_empty() && re.is_match(v))
            .map(str::to_string)
    };
    Receipt {
        original_tokens: original,
        packed_tokens: packed,
        tokens_saved: saved,
        saved_percent,
        prefix_hash: text("x-nexus-prefix-hash", &PREFIX_HASH),
        execution_mode: text("x-nexus-execution-mode", &EXEC_MODE),
        images_deduped: int_header(headers, "x-nexus-vision-images-deduped"),
    }
}

/// The assistant text of one Ollama `/api/chat` chunk, OpenAI chunk or `/api/generate` chunk.
pub fn chunk_text(chunk: &Map<String, Value>) -> String {
    if let Some(Value::String(s)) = chunk
        .get("message")
        .and_then(Value::as_object)
        .and_then(|m| m.get("content"))
    {
        return s.clone();
    }
    if let Some(Value::String(s)) = chunk
        .get("choices")
        .and_then(Value::as_array)
        .and_then(|c| c.first())
        .and_then(Value::as_object)
        .and_then(|c| c.get("delta"))
        .and_then(Value::as_object)
        .and_then(|d| d.get("content"))
    {
        return s.clone();
    }
    match chunk.get("response") {
        Some(Value::String(s)) => s.clone(),
        _ => String::new(),
    }
}

/// Token and timing counters from the final Ollama chunk (nanoseconds → milliseconds).
#[derive(Clone, Debug, PartialEq)]
pub struct ChunkStats {
    pub prompt_tokens: Option<f64>,
    pub completion_tokens: Option<f64>,
    pub total_ms: Option<f64>,
}

pub fn chunk_stats(chunk: &Map<String, Value>) -> ChunkStats {
    let n = |k: &str| match chunk.get(k) {
        Some(Value::Number(x)) if json_f64(x).is_finite() && json_f64(x) >= 0.0 => {
            Some(json_f64(x))
        }
        _ => None,
    };
    ChunkStats {
        prompt_tokens: n("prompt_eval_count"),
        completion_tokens: n("eval_count"),
        total_ms: n("total_duration").map(|t| js_round(t / 1e6)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_split_lines() {
        let mut d = NdjsonDecoder::new();
        assert!(d.push("{\"a\":1}\n{\"b\"").unwrap().len() == 1);
        let rest = d.push(":2}\n\ndata: [DONE]\n[1]\n").unwrap();
        assert_eq!(rest.len(), 2);
        assert_eq!(rest[1].get("done"), Some(&Value::Bool(true)));
        assert!(d.push("{\"tail\":true}").unwrap().is_empty());
        assert_eq!(d.flush().len(), 1);
    }

    #[test]
    fn refuses_long_lines() {
        let mut d = NdjsonDecoder::new();
        assert!(d.push(&"x".repeat(MAX_LINE_BYTES)).is_ok());
        assert_eq!(d.push("y").unwrap_err(), "Stream line exceeded 1 MiB");
    }

    #[test]
    fn receipt_from_headers() {
        let h = filter_nexus_headers([
            ("X-Nexus-Original-Tokens", "1000"),
            ("x-nexus-packed-tokens", " 250 "),
            ("cookie", "s"),
        ]);
        assert_eq!(h.len(), 2);
        let r = parse_receipt(&h);
        assert_eq!(r.tokens_saved, Some(750.0));
        assert_eq!(r.saved_percent, Some(75.0));
    }
}
