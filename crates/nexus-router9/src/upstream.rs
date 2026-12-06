//! File: crates/nexus-router9/src/upstream.rs
//!
//! Purpose: opens one streaming request to one provider (Ollama native, OpenAI-compatible or Anthropic) and turns
//! its stream into `Ev` events. Always streams upstream, also for non-streaming clients, so the router can time
//! the first token and fall back before anything reaches the client.
//! Inputs: provider config, internal request body, router decisions (num_ctx, keep_alive, think).
//! Outputs: `UpStream` yielding batches of `Ev`.
//! Security:
//!  - API keys are read from the environment variable the provider names, only at call time, and only sent in the
//!    provider's own auth header; they are never logged or put in status (CWE-532, CWE-798; NIST IA-5).
//!  - Only fixed endpoint paths are appended to the configured base URL (CWE-918).
//!  - A line longer than 4 MiB without a newline is refused (CWE-400 memory exhaustion by a broken upstream).
//!  - Upstream error bodies are reduced to a short message; no URLs or headers are echoed (CWE-209).
//! Dependencies: reqwest, serde_json.

use crate::config::{Format, Provider};
use crate::ollama::short;
use crate::translate::{anthropic_event, internal_to_anthropic, internal_to_ollama, ollama_line, openai_chunk, Ev};
use serde_json::Value;
use std::collections::HashMap;

const MAX_LINE: usize = 4 * 1024 * 1024;

/// Why an attempt failed, and whether trying another member makes sense.
#[derive(Debug, Clone)]
pub struct Fail {
    pub reason: String,
    /// The request itself is bad for every member (e.g. 400 schema error on an OpenAI upstream is still worth
    /// one more member, so this is only set for authentication problems of the router's own client).
    pub fatal: bool,
}

impl Fail {
    pub fn soft(reason: impl Into<String>) -> Self {
        Fail { reason: reason.into(), fatal: false }
    }
}

/// One live upstream stream.
pub struct UpStream {
    resp: reqwest::Response,
    fmt: Format,
    buf: Vec<u8>,
    tool_index: usize,
    saw_tool: bool,
    oa_ids: HashMap<usize, bool>,
    an_blocks: HashMap<u64, usize>,
    an_usage: Option<u64>,
    ended: bool,
}

/// Ollama decisions for this request.
pub struct OllamaOpts<'a> {
    pub num_ctx: u32,
    pub num_predict: Option<u64>,
    pub keep_alive: &'a str,
    pub think: Option<bool>,
}

/// Sends the request. Returns once response headers arrive (Ollama sends them after load + prefill).
pub async fn open(http: &reqwest::Client, p: &Provider, model: &str, body: &Value, ol: Option<OllamaOpts<'_>>) -> Result<UpStream, Fail> {
    let base = p.base_url.trim_end_matches('/');
    let key = p.key_env.as_deref().and_then(|k| std::env::var(k).ok()).filter(|k| !k.is_empty());
    if p.key_env.is_some() && key.is_none() {
        return Err(Fail::soft(format!("{} has no API key: set the environment variable {}", p.id, p.key_env.as_deref().unwrap_or(""))));
    }
    let req = match p.format {
        Format::Ollama => {
            let o = ol.unwrap_or(OllamaOpts { num_ctx: 8192, num_predict: None, keep_alive: "30m", think: None });
            let b = internal_to_ollama(model, body, o.num_ctx, o.num_predict, o.keep_alive, o.think);
            let mut r = http.post(format!("{base}/api/chat")).json(&b);
            if let Some(k) = &key {
                r = r.bearer_auth(k);
            }
            r
        }
        Format::Openai => {
            let mut b = body.clone();
            b["model"] = Value::String(model.to_string());
            b["stream"] = Value::Bool(true);
            if let Some(o) = b.as_object_mut() {
                o.remove("stream_options");
            }
            let mut r = http.post(format!("{base}/chat/completions")).json(&b);
            if let Some(k) = &key {
                r = r.bearer_auth(k);
            }
            r
        }
        Format::Anthropic => {
            let b = internal_to_anthropic(model, body);
            let mut r = http.post(format!("{base}/messages")).header("anthropic-version", "2023-06-01").json(&b);
            if let Some(k) = &key {
                r = r.header("x-api-key", k);
            }
            r
        }
    };
    let resp = req.send().await.map_err(|e| Fail::soft(format!("{}: {}", p.id, short(&e))))?;
    let status = resp.status();
    if !status.is_success() {
        let text = resp.text().await.unwrap_or_default();
        let msg = serde_json::from_str::<Value>(&text)
            .ok()
            .and_then(|v| {
                v.pointer("/error/message").or(v.get("error")).or(v.get("message")).map(|m| match m {
                    Value::String(s) => s.clone(),
                    o => o.to_string(),
                })
            })
            .unwrap_or_else(|| "no details".into());
        let msg: String = msg.chars().filter(|c| !c.is_control()).take(240).collect();
        return Err(Fail::soft(format!("HTTP {} from {}: {msg}", status.as_u16(), p.id)));
    }
    Ok(UpStream { resp, fmt: p.format, buf: Vec::new(), tool_index: 0, saw_tool: false, oa_ids: HashMap::new(), an_blocks: HashMap::new(), an_usage: None, ended: false })
}

impl UpStream {
    fn parse_line(&mut self, line: &str) -> Result<Vec<Ev>, String> {
        let line = line.trim_end_matches('\r');
        if line.is_empty() {
            return Ok(vec![]);
        }
        match self.fmt {
            Format::Ollama => ollama_line(line, &mut self.tool_index, &mut self.saw_tool),
            Format::Openai => match line.strip_prefix("data:") {
                Some(d) => openai_chunk(d.trim_start(), &mut self.oa_ids),
                None => Ok(vec![]),
            },
            Format::Anthropic => match line.strip_prefix("data:") {
                Some(d) => anthropic_event(d.trim_start(), &mut self.an_blocks, &mut self.tool_index, &mut self.an_usage),
                None => Ok(vec![]),
            },
        }
    }

    /// Next batch of events. `None` = the stream ended. A stream that ends without a finish event yields a
    /// synthetic `Done{stop}` so clients always get a proper end.
    pub async fn next(&mut self) -> Option<Result<Vec<Ev>, String>> {
        loop {
            if let Some(pos) = self.buf.iter().position(|b| *b == b'\n') {
                let line: Vec<u8> = self.buf.drain(..=pos).collect();
                let s = String::from_utf8_lossy(&line[..line.len() - 1]).to_string();
                match self.parse_line(&s) {
                    Ok(v) if v.is_empty() => continue,
                    other => return Some(other),
                }
            }
            if self.ended {
                if !self.buf.is_empty() {
                    let s = String::from_utf8_lossy(&std::mem::take(&mut self.buf)).to_string();
                    return Some(self.parse_line(&s));
                }
                return None;
            }
            match self.resp.chunk().await {
                Ok(Some(c)) => {
                    self.buf.extend_from_slice(&c);
                    if self.buf.len() > MAX_LINE && !self.buf.contains(&b'\n') {
                        return Some(Err("upstream sent an over-long line".into()));
                    }
                }
                Ok(None) => self.ended = true,
                Err(e) => return Some(Err(format!("stream broke: {}", short(&e)))),
            }
        }
    }
}
