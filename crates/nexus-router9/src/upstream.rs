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
use crate::translate::{
    anthropic_event, internal_to_anthropic, internal_to_ollama, ollama_line, openai_chunk, Ev,
};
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
    /// `NTI-21`: the provider said "slow down" (HTTP 429 or 503). `Some(seconds)` is its `Retry-After` value when it
    /// sent a usable one, `Some(0)` when it sent none; the dispatcher turns this into a capped member cooldown.
    pub retry_after_s: Option<u64>,
}

impl Fail {
    pub fn soft(reason: impl Into<String>) -> Self {
        Fail {
            reason: reason.into(),
            fatal: false,
            retry_after_s: None,
        }
    }
}

/// `NTI-28`: trims `max_tokens` / `max_completion_tokens` in an outgoing body to the provider's cap (when set).
/// SECURITY: only lowers a client value (never raises it), so a provider's own limit stays the upper bound (CWE-400).
pub fn cap_output_tokens(b: &mut Value, cap: Option<u64>) {
    let Some(cap) = cap else { return };
    for k in ["max_tokens", "max_completion_tokens"] {
        if let Some(n) = b.get(k).and_then(Value::as_u64) {
            if n > cap {
                b[k] = Value::from(cap.max(1));
            }
        }
    }
}

/// The reply limit in an OpenAI-shaped body (`max_tokens`, else `max_completion_tokens`).
pub fn reply_limit(body: &Value) -> Option<u64> {
    body.get("max_tokens")
        .or(body.get("max_completion_tokens"))
        .and_then(Value::as_u64)
}

/// `BML-11`: request header that hands a client's thinking budget to a NEXUS runtime on `/api/chat` and
/// `/v1/chat/completions` (`THINK_BUDGET_HEADER` in `crates/nexus-runtime/src/server.rs`). The runtime uses it as a
/// thinking cap when the model has a thinking block and leaves it out otherwise.
pub const THINK_BUDGET_HEADER: &str = "x-nexus-think-budget";

/// Largest value the runtime accepts in [`THINK_BUDGET_HEADER`]; more than any reply can use.
const MAX_THINK_BUDGET_HEADER: u64 = 1_000_000;

/// `BML-11`: the value of [`THINK_BUDGET_HEADER`] for one request, or `None` when the header is not sent.
///
/// `budget` is the client's thinking budget, `asked` the client's reply limit and `served` the limit in the request
/// that goes upstream. When the router lowered the limit, a quarter of the reply is kept for the answer: the runtime
/// sees only the lowered number, and a budget of 31,999 tokens in a reply of 4,096 would cap nothing. Without a limit
/// upstream the runtime makes that room itself.
///
/// Security: sent only to providers without an API key and outside the P2P network, which is how local servers are
/// configured. The router cannot tell which local server is a NEXUS runtime; the others ignore a header they do not
/// know (RFC 9110, section 5.1), and a cloud provider learns nothing about the client's setup (CWE-200). The value is a
/// number written by this function, so nothing from the client reaches the header line (CWE-113).
pub fn think_wish(
    p: &Provider,
    budget: Option<u64>,
    asked: Option<u64>,
    served: Option<u64>,
) -> Option<u64> {
    let budget = budget.filter(|_| p.key_env.is_none() && !p.network)?;
    let most = match served {
        Some(s) if asked.is_none_or(|a| a > s) => s - s / 4,
        _ => MAX_THINK_BUDGET_HEADER,
    };
    Some(budget.min(most).clamp(1, MAX_THINK_BUDGET_HEADER))
}

/// `NTI-21`: reads an HTTP `Retry-After` value given as delta-seconds. An HTTP-date or anything else gives `Some(0)`
/// ("use the default cooldown"). SECURITY: the number is parsed with a length cap and later clamped by the
/// dispatcher (`cooldown_max_s`), so a hostile or broken upstream cannot bench a member for days (CWE-400, CWE-20).
pub fn parse_retry_after(v: Option<&str>) -> u64 {
    v.map(str::trim)
        .filter(|t| !t.is_empty() && t.len() <= 10)
        .and_then(|t| t.parse::<u64>().ok())
        .unwrap_or(0)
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
/// `think_budget` is the client's thinking budget, passed on as [`think_wish`] says (`BML-11`).
/// `count` asks an OpenAI-format provider to report the tokens at the end of the stream, for the spending record.
pub async fn open(
    http: &nexus_tls::RoutedClient,
    p: &Provider,
    model: &str,
    body: &Value,
    ol: Option<OllamaOpts<'_>>,
    think_budget: Option<u64>,
    count: bool,
) -> Result<UpStream, Fail> {
    let base = p.base_url.trim_end_matches('/');
    let key = p
        .key_env
        .as_deref()
        .and_then(|k| std::env::var(k).ok())
        .filter(|k| !k.is_empty());
    if p.key_env.is_some() && key.is_none() {
        return Err(Fail::soft(format!(
            "{} has no API key: set the environment variable {}",
            p.id,
            p.key_env.as_deref().unwrap_or("")
        )));
    }
    let req = match p.format {
        Format::Ollama => {
            let o = ol.unwrap_or(OllamaOpts {
                num_ctx: 8192,
                num_predict: None,
                keep_alive: "30m",
                think: None,
            });
            let b =
                internal_to_ollama(model, body, o.num_ctx, o.num_predict, o.keep_alive, o.think);
            let mut r = http.post(format!("{base}/api/chat")).json(&b);
            // BML-11: a budget is of no use when the router has switched thinking off for this request.
            let budget = think_budget.filter(|_| o.think != Some(false));
            if let Some(n) = think_wish(p, budget, reply_limit(body), o.num_predict) {
                r = r.header(THINK_BUDGET_HEADER, n);
            }
            if let Some(k) = &key {
                r = r.bearer_auth(k);
            }
            r
        }
        Format::Openai => {
            // NSR-40: a network gateway takes `model#selector`; the selector becomes X-P2P-* headers.
            // SECURITY: values come only from fixed word lists or allow-listed tier names (CWE-113); a bad
            // selector fails this attempt before anything is sent (CWE-20).
            let (model, p2p_headers) = if p.network {
                crate::p2p::resolve(model, p.network_defaults.as_deref())
                    .map_err(|e| Fail::soft(format!("{}: {e}", p.id)))?
            } else {
                (model, Vec::new())
            };
            let mut b = body.clone();
            cap_output_tokens(&mut b, p.max_output_tokens);
            b["model"] = Value::String(model.to_string());
            b["stream"] = Value::Bool(true);
            if let Some(o) = b.as_object_mut() {
                o.remove("stream_options");
                if count {
                    o.insert(
                        "stream_options".into(),
                        serde_json::json!({"include_usage": true}),
                    );
                }
            }
            let mut r = http.post(format!("{base}/chat/completions")).json(&b);
            for (name, value) in p2p_headers {
                r = r.header(name, value);
            }
            // BML-11: the runtime's OpenAI route takes the same header as `/api/chat`.
            if let Some(n) = think_wish(p, think_budget, reply_limit(body), reply_limit(&b)) {
                r = r.header(THINK_BUDGET_HEADER, n);
            }
            if let Some(k) = &key {
                r = r.bearer_auth(k);
            }
            r
        }
        Format::Anthropic => {
            let mut b = internal_to_anthropic(model, body);
            cap_output_tokens(&mut b, p.max_output_tokens);
            let mut r = http
                .post(format!("{base}/messages"))
                .header("anthropic-version", "2023-06-01")
                .json(&b);
            if let Some(k) = &key {
                r = r.header("x-api-key", k);
            }
            r
        }
    };
    let resp = req
        .send()
        .await
        .map_err(|e| Fail::soft(format!("{}: {}", p.id, short(&e))))?;
    let status = resp.status();
    if !status.is_success() {
        // NTI-21: remember a rate limit / overload signal before the body is read (headers are consumed with it).
        let slow_down = matches!(status.as_u16(), 429 | 503).then(|| {
            parse_retry_after(
                resp.headers()
                    .get("retry-after")
                    .and_then(|h| h.to_str().ok()),
            )
        });
        let text = resp.text().await.unwrap_or_default();
        let msg = serde_json::from_str::<Value>(&text)
            .ok()
            .and_then(|v| {
                v.pointer("/error/message")
                    .or(v.get("error"))
                    .or(v.get("message"))
                    .map(|m| match m {
                        Value::String(s) => s.clone(),
                        o => o.to_string(),
                    })
            })
            .unwrap_or_else(|| "no details".into());
        let msg: String = msg.chars().filter(|c| !c.is_control()).take(240).collect();
        let mut f = Fail::soft(format!("HTTP {} from {}: {msg}", status.as_u16(), p.id));
        f.retry_after_s = slow_down;
        return Err(f);
    }
    Ok(UpStream {
        resp,
        fmt: p.format,
        buf: Vec::new(),
        tool_index: 0,
        saw_tool: false,
        oa_ids: HashMap::new(),
        an_blocks: HashMap::new(),
        an_usage: None,
        ended: false,
    })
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
                Some(d) => anthropic_event(
                    d.trim_start(),
                    &mut self.an_blocks,
                    &mut self.tool_index,
                    &mut self.an_usage,
                ),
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

#[cfg(test)]
mod bml11_tests {
    use super::*;

    /// A provider with these extra config fields, read the way the config file is read.
    fn provider(extra: Value) -> Provider {
        let mut v =
            serde_json::json!({"id":"p","format":"openai","base_url":"http://127.0.0.1:11436/v1"});
        for (k, x) in extra.as_object().expect("an object") {
            v[k] = x.clone();
        }
        serde_json::from_value(v).expect("a provider")
    }

    #[test]
    fn a_budget_leaves_room_for_the_answer_when_the_limit_is_lowered() {
        let p = provider(serde_json::json!({}));
        // The client's own limit is served: its budget is its own business.
        assert_eq!(
            think_wish(&p, Some(1024), Some(2000), Some(2000)),
            Some(1024)
        );
        assert_eq!(
            think_wish(&p, Some(5000), Some(2000), Some(2000)),
            Some(5000)
        );
        // The router lowered the limit, or chose one the client did not name: a quarter stays for the answer.
        assert_eq!(
            think_wish(&p, Some(31_999), Some(32_000), Some(4096)),
            Some(3072)
        );
        assert_eq!(think_wish(&p, Some(8192), None, Some(4096)), Some(3072));
        assert_eq!(
            think_wish(&p, Some(100), Some(32_000), Some(4096)),
            Some(100)
        );
        // No limit goes upstream: the runtime makes the room, because it knows the model's window.
        assert_eq!(think_wish(&p, Some(8192), None, None), Some(8192));
        // SECURITY: the header value stays in the range the runtime accepts, whatever the client sent (CWE-20).
        assert_eq!(think_wish(&p, Some(u64::MAX), None, None), Some(1_000_000));
        assert_eq!(think_wish(&p, Some(9), Some(5), Some(0)), Some(1));
        assert_eq!(think_wish(&p, None, Some(32_000), Some(4096)), None);
    }

    /// SECURITY: a provider with an API key or in the P2P network never learns the budget (CWE-200).
    #[test]
    fn only_local_providers_get_the_budget() {
        for extra in [
            serde_json::json!({"key_env":"SOME_KEY"}),
            serde_json::json!({"network":true}),
        ] {
            let p = provider(extra.clone());
            assert_eq!(think_wish(&p, Some(1024), None, None), None, "{extra}");
        }
    }
}

#[cfg(test)]
mod nti21_tests {
    use super::parse_retry_after;

    #[test]
    fn output_tokens_are_trimmed_not_raised() {
        let mut b = serde_json::json!({"max_tokens": 32000, "max_completion_tokens": 100});
        super::cap_output_tokens(&mut b, Some(4096));
        assert_eq!(
            (
                b["max_tokens"].as_u64(),
                b["max_completion_tokens"].as_u64()
            ),
            (Some(4096), Some(100))
        );
        let mut c = serde_json::json!({"max_tokens": 32000});
        super::cap_output_tokens(&mut c, None);
        assert_eq!(c["max_tokens"], 32000);
    }

    #[test]
    fn retry_after_values() {
        assert_eq!(parse_retry_after(Some("30")), 30);
        assert_eq!(parse_retry_after(Some(" 7 ")), 7);
        // HTTP-date, junk, empty, absent and absurdly long values fall back to the default (0 = default).
        assert_eq!(parse_retry_after(Some("Wed, 21 Oct 2015 07:28:00 GMT")), 0);
        assert_eq!(parse_retry_after(Some("-5")), 0);
        assert_eq!(parse_retry_after(Some("")), 0);
        assert_eq!(parse_retry_after(None), 0);
        assert_eq!(parse_retry_after(Some("99999999999")), 0);
    }
}
