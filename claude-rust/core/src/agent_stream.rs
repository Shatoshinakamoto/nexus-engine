//! File: claude-rust/core/src/agent_stream.rs
//!
//! Purpose: CLI-4 (docs/roadmap/DEVELOP-TAB-AND-NEXUS-CLI-PLAN.md): type while the model answers in `nexus`. The
//! answer streams to the terminal; a line you type meanwhile is sent into the running answer through the mid-prompt
//! injection routes (docs/features/mid-prompt-injection.md, mid-prompt-extensions.md):
//! - `text`   add context, keep going (`"as": "context"`, MPX-3);
//! - `!text`  interrupt now with a new user turn (`"as": "user_turn"`, MPI);
//! - `>text`  after this answer (`"when": "after_answer"`, MPX-1).
//! It uses the Ollama-shaped `POST /api/chat` with `"stream": true, "nexus_inject": true`, which nexus-runtime serves
//! natively and the NEXUS proxy serves for every model (natively, or by labelled cancel-and-resume for Ollama).
//!
//! Inputs and trust boundaries:
//! - One thread reads the terminal (stdin) into a channel; the same channel answers the agent's yes/no questions
//!   ([`LineApprover`]), so a typed line is never taken by both. Lines are capped at 32 KiB (the routes' own cap).
//! - The stream is untrusted: each line at most 1 MiB, the whole answer at most 1 MiB, JSON only; control
//!   characters are stripped before the text reaches the terminal (CWE-150).
//! - The session id from the first line is used only for this answer's inject route on the same endpoint and is
//!   never printed or saved (CWE-639). The endpoint rule is the agent's (https, or http to loopback; CWE-319).
//!
//! Dependencies: reqwest + tokio (already in this crate); crate::work_loop::Model.

use std::io::{BufRead, Write};
use std::sync::mpsc::{Receiver, TryRecvError};
use std::sync::Mutex;
use std::time::Duration;

use serde_json::{json, Value};

use crate::agent_cli::Approver;
use crate::work_loop::{Model, Sent};

/// Largest line typed into a running answer (the inject routes' cap).
pub const MAX_INJECT_BYTES: usize = 32 * 1024;
/// Largest streamed line and whole answer.
const MAX_LINE: usize = 1 << 20;

/// Terminal lines, read by one thread.
pub struct Lines {
    rx: Mutex<Receiver<String>>,
}

impl Lines {
    /// Starts the reader thread on stdin. Each line is capped at [`MAX_INJECT_BYTES`].
    pub fn stdin() -> Lines {
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let stdin = std::io::stdin();
            let mut lock = stdin.lock();
            loop {
                let mut buf = Vec::new();
                match std::io::Read::take(&mut lock, MAX_INJECT_BYTES as u64 + 1).read_until(b'\n', &mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {
                        let line = String::from_utf8_lossy(&buf).trim_end_matches(['\r', '\n']).to_string();
                        if tx.send(line).is_err() {
                            break;
                        }
                    }
                }
            }
        });
        Lines { rx: Mutex::new(rx) }
    }

    /// From a channel (tests).
    pub fn from(rx: Receiver<String>) -> Lines {
        Lines { rx: Mutex::new(rx) }
    }

    fn try_next(&self) -> Option<String> {
        match self.rx.lock().ok()?.try_recv() {
            Ok(l) => Some(l),
            Err(TryRecvError::Empty | TryRecvError::Disconnected) => None,
        }
    }

    fn next_blocking(&self) -> Option<String> {
        self.rx.lock().ok()?.recv().ok()
    }
}

/// Answers yes/no questions from the shared terminal lines (so typed lines are not split between two readers).
/// Security: only "y"/"yes" is yes; the end of input is no (deny by default, NIST AC-3). Lines typed before the
/// question (meant for the model) are dropped first, so an early "y" cannot approve a later question.
pub struct LineApprover<'a> {
    pub lines: &'a Lines,
}

impl Approver for LineApprover<'_> {
    fn ask(&mut self, question: &str, detail: &str) -> bool {
        while self.lines.try_next().is_some() {}
        // SECURITY: NTI-69: same terminal cleaning as TerminalApprover (CWE-150).
        let (question, detail) = (
            crate::agent_cli::terminal_safe(question),
            crate::agent_cli::terminal_safe(detail),
        );
        eprintln!("\n{detail}\n{question} [y/N] ");
        let _ = std::io::stderr().flush();
        self.lines
            .next_blocking()
            .is_some_and(|l| matches!(l.trim().to_ascii_lowercase().as_str(), "y" | "yes"))
    }
}

/// How a typed line is sent.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Inject {
    Context(String),
    Interrupt(String),
    After(String),
}

/// Parses a typed line: `!text` interrupt, `>text` after this answer, anything else is context. Empty = None.
pub fn parse_inject(line: &str) -> Option<Inject> {
    let t = line.trim();
    if t.is_empty() {
        return None;
    }
    let cut = |s: &str| -> String {
        let mut s = s.trim().to_string();
        while s.len() > MAX_INJECT_BYTES {
            s.pop();
        }
        s
    };
    Some(if let Some(r) = t.strip_prefix('!') {
        Inject::Interrupt(cut(r))
    } else if let Some(r) = t.strip_prefix('>') {
        Inject::After(cut(r))
    } else {
        Inject::Context(cut(t))
    })
    .filter(|i| !matches!(i, Inject::Context(s) | Inject::Interrupt(s) | Inject::After(s) if s.is_empty()))
}

impl Inject {
    /// The inject route body.
    pub fn body(&self) -> Value {
        match self {
            Inject::Context(c) => json!({"content": c, "as": "context"}),
            Inject::Interrupt(c) => json!({"content": c, "as": "user_turn"}),
            Inject::After(c) => json!({"content": c, "as": "user_turn", "when": "after_answer"}),
        }
    }
    fn text(&self) -> String {
        match self {
            Inject::Context(c) => format!("context: {c}"),
            Inject::Interrupt(c) => format!("interrupt: {c}"),
            Inject::After(c) => format!("after the answer: {c}"),
        }
    }
}

/// A streaming chat model that takes typed lines into the running answer.
pub struct StreamModel<'a> {
    base: String,
    model: String,
    key: Option<String>,
    max_tokens: u32,
    rt: tokio::runtime::Runtime,
    client: reqwest::Client,
    lines: &'a Lines,
    /// Print the answer while it streams.
    pub echo: bool,
    notes: Vec<String>,
    prompt_tokens: u64,
    completion_tokens: u64,
    /// SHP-14: see [`Model::last_send`] and [`Model::limit_call`].
    last_send: Sent,
    call_limit: Option<Duration>,
    /// SHP-15: the provider's typed usage limit, from the last request.
    usage_limit: Option<crate::usage_limit::UsageLimit>,
}

impl<'a> StreamModel<'a> {
    /// Same endpoint rule as work_loop::HttpModel (https, or http to loopback only).
    pub fn new(base: &str, model: &str, key: Option<String>, max_tokens: u32, lines: &'a Lines) -> Result<Self, String> {
        let url = reqwest::Url::parse(base).map_err(|_| "The endpoint is not a URL.".to_string())?;
        let loopback = matches!(url.host_str(), Some("127.0.0.1" | "localhost" | "[::1]" | "::1"));
        if !(url.scheme() == "https" || (url.scheme() == "http" && loopback)) {
            return Err("The endpoint must be https, or http on this computer (127.0.0.1 / localhost).".into());
        }
        if model.is_empty() || model.len() > 200 {
            return Err("Name a model (at most 200 characters).".into());
        }
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().map_err(|e| e.to_string())?;
        // No whole-request timeout: a long answer may stream for a while; a 300 s gap between chunks ends it.
        // SECURITY: a server on this computer: no proxy and no redirects (CWE-200, CWE-601).
        let client = crate::local_http::client_for(&url, |b| {
            b.read_timeout(Duration::from_secs(300)).connect_timeout(Duration::from_secs(20))
        })
        .map_err(|e| e.to_string())?;
        Ok(Self {
            base: crate::work_loop::server_base(base).to_string(),
            model: model.to_string(),
            key,
            max_tokens: max_tokens.clamp(64, 8192),
            rt,
            client,
            lines,
            echo: true,
            notes: Vec::new(),
            prompt_tokens: 0,
            completion_tokens: 0,
            last_send: Sent::Unknown,
            call_limit: None,
            usage_limit: None,
        })
    }
}

impl Model for StreamModel<'_> {
    fn chat(&mut self, system: &str, user: &str) -> Result<String, String> {
        self.chat_turns("", system, &[("user".to_string(), user.to_string())])
    }

    fn usage(&self) -> (u64, u64) {
        (self.prompt_tokens, self.completion_tokens)
    }

    fn take_notes(&mut self) -> Vec<String> {
        std::mem::take(&mut self.notes)
    }

    fn last_send(&self) -> Sent {
        self.last_send
    }

    fn limit(&self) -> Option<crate::usage_limit::UsageLimit> {
        self.usage_limit
    }

    fn limit_call(&mut self, max: Option<Duration>) {
        self.call_limit = max;
    }

    fn chat_turns(&mut self, _slot: &str, system: &str, turns: &[(String, String)]) -> Result<String, String> {
        let mut messages = vec![json!({"role": "system", "content": system})];
        for (role, text) in turns {
            let role = if role == "assistant" { "assistant" } else { "user" };
            messages.push(json!({"role": role, "content": text}));
        }
        let body = json!({"model": self.model, "messages": messages, "stream": true, "nexus_inject": true,
            "options": {"temperature": 0.2, "num_predict": self.max_tokens}});
        let mut req = self
            .client
            .post(format!("{}/api/chat", self.base))
            .header("content-type", "application/json")
            .body(serde_json::to_vec(&body).map_err(|e| e.to_string())?);
        if let Some(k) = &self.key {
            req = req.bearer_auth(k);
        }
        if let Some(t) = self.call_limit {
            req = req.timeout(t);
        }
        self.last_send = Sent::Unknown;
        self.usage_limit = None;
        let (sent, over) = (&mut self.last_send, &mut self.usage_limit);
        let (base, key, client, lines, echo) = (self.base.clone(), self.key.clone(), self.client.clone(), self.lines, self.echo);
        let mut notes = Vec::new();
        let (answer, pt, ct) = self.rt.block_on(async {
            let mut r = req.send().await.map_err(|e| {
                if e.is_connect() {
                    *sent = Sent::NotSent;
                }
                format!("The model endpoint did not answer: {e}")
            })?;
            if !r.status().is_success() {
                if r.status().is_client_error() {
                    *sent = Sent::Refused;
                }
                let (why, limit) = crate::usage_limit::refused(r).await;
                *over = limit;
                return Err(why);
            }
            let (mut buf, mut answer, mut sid) = (Vec::<u8>::new(), String::new(), None::<String>);
            let (mut pt, mut ct) = (0u64, 0u64);
            if echo {
                eprintln!("(type while it answers: text = add context, !text = interrupt, >text = after this answer)");
            }
            loop {
                // Typed lines go into the running answer.
                while let Some(line) = lines.try_next() {
                    let Some(inj) = parse_inject(&line) else { continue };
                    let Some(id) = &sid else {
                        eprintln!("  (not sent: the answer has not started yet)");
                        continue;
                    };
                    let mut q = client
                        .post(format!("{base}/v1/nexus/sessions/{id}/inject"))
                        .header("content-type", "application/json")
                        .body(inj.body().to_string());
                    if let Some(k) = &key {
                        q = q.bearer_auth(k);
                    }
                    match q.send().await {
                        Ok(resp) if resp.status().is_success() => {
                            eprintln!("  [sent {}]", inj.text().chars().take(80).collect::<String>());
                            notes.push(inj.text());
                        }
                        Ok(resp) => eprintln!("  (not sent: the endpoint said {})", resp.status()),
                        Err(_) => eprintln!("  (not sent: the endpoint did not answer)"),
                    }
                }
                let chunk: Vec<u8> = match tokio::time::timeout(Duration::from_millis(200), r.chunk()).await {
                    Err(_) => continue, // no bytes yet: check typed lines again
                    Ok(Ok(Some(c))) => c.to_vec(),
                    Ok(Ok(None)) => break,
                    Ok(Err(e)) => return Err(format!("The answer stream broke: {e}")),
                };
                buf.extend_from_slice(&chunk);
                if buf.len() > MAX_LINE {
                    return Err("A streamed line is longer than 1 MiB.".into());
                }
                while let Some(nl) = buf.iter().position(|b| *b == b'\n') {
                    let line: Vec<u8> = buf.drain(..=nl).collect();
                    let Ok(v) = serde_json::from_slice::<Value>(&line) else { continue };
                    if let Some(s) = v.get("nexus_session").and_then(Value::as_str) {
                        // SECURITY: only a well-formed id becomes part of a URL (CWE-20, CWE-639).
                        if !s.is_empty() && s.len() <= 64 && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-') {
                            sid = Some(s.to_string());
                        }
                    }
                    if let Some(t) = v.pointer("/message/content").and_then(Value::as_str) {
                        if answer.len() + t.len() > MAX_LINE {
                            return Err("The answer is longer than 1 MiB.".into());
                        }
                        answer.push_str(t);
                        if echo {
                            eprint!("{}", crate::develop::tail_text(t.as_bytes(), t.len() + 1));
                            let _ = std::io::stderr().flush();
                        }
                    }
                    if v.get("done").and_then(Value::as_bool) == Some(true) {
                        pt = v.get("prompt_eval_count").and_then(Value::as_u64).unwrap_or(0);
                        ct = v.get("eval_count").and_then(Value::as_u64).unwrap_or(0);
                    }
                }
            }
            if echo {
                eprintln!();
            }
            Ok((answer, pt, ct))
        })?;
        self.prompt_tokens += pt;
        self.completion_tokens += ct;
        self.notes.extend(notes);
        Ok(answer)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn typed_lines_map_to_inject_bodies() {
        assert_eq!(parse_inject("  "), None);
        assert_eq!(parse_inject("!"), None);
        assert_eq!(parse_inject("use tabs").unwrap().body(), json!({"content": "use tabs", "as": "context"}));
        assert_eq!(parse_inject("!stop, use Rust").unwrap().body(), json!({"content": "stop, use Rust", "as": "user_turn"}));
        assert_eq!(parse_inject(">then add tests").unwrap().body(), json!({"content": "then add tests", "as": "user_turn", "when": "after_answer"}));
        let long = "x".repeat(MAX_INJECT_BYTES + 10);
        match parse_inject(&long).unwrap() {
            Inject::Context(s) => assert_eq!(s.len(), MAX_INJECT_BYTES),
            _ => panic!(),
        }
    }

    #[test]
    fn approver_drops_lines_typed_before_the_question() {
        let (tx, rx) = std::sync::mpsc::channel();
        let lines = Lines::from(rx);
        tx.send("y".into()).unwrap(); // typed earlier, meant for the model
        tx.send("y".into()).unwrap();
        let mut a = LineApprover { lines: &lines };
        // Both early lines are dropped; the next line answers. Then the sender is gone: end of input = no.
        let t = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(100));
            tx.send("n".into()).unwrap();
        });
        assert!(!a.ask("Run?", "detail"));
        t.join().unwrap();
        assert!(!a.ask("Run?", "detail"));
    }
}
