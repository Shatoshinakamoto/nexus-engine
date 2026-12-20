// =============================================================================
// File: crates/nexus-runtime/src/fourth_mode_confidence_stream.rs
// @security NIST SP 800-53 SI-10 / SC-5, NIST SSDF PW.5, CWE-20 / CWE-400 / CWE-754
// Purpose: CAP-358 (fourth mode, Domain IX): per-span confidence colours streamed next to the text of a reply
//          (`"nexus_confidence": true` on `/api/chat`, the route NEXUS Desktop uses). Each text piece the stream
//          sends gets an epistemic span:
//            - green  = copied: the run of answer text ending here occurs WORD FOR WORD in the context the caller
//                       sent (system / user / tool messages) and is at least MIN_COPY_BYTES long. This is checked
//                       here by substring search, not claimed by the model;
//            - yellow = inferred: the model's own probability of every token in the piece was at least
//                       YELLOW_MIN (raw logits, before temperature, penalties or bias);
//            - red    = speculative: some token in the piece was below YELLOW_MIN, or no probability was observed
//                       for it (fail closed: a forced or drafted token whose probability is unknown is red).
//          A green run that becomes long enough re-colours the earlier pieces of the run (the span covers the
//          whole run, and the desktop lets a later span win).
// Inputs: the request's message texts (untrusted, capped at MAX_CONTEXT_BYTES) and the released text pieces of
//         the stream; per-token probabilities from `crate::confidence` (the engine thread records them only while
//         a `TokenProbGuard` is alive on that thread).
// Outputs: JSON spans `{start, end, h, o, p}` in Unicode code points of the stream's text (the unit the desktop
//          and the rollback notices use), attached to the NDJSON line as `nexus_epistemic`.
// Security: opt-in only (no field for a client that did not ask); bounded memory: context capped at 1 MiB and the
//          copy run at 64 KiB, so each piece costs at most one 1 MiB substring search (CWE-400); probabilities
//          that are not finite count as red, never as confident (CWE-754); spans carry positions, a colour, an
//          origin word and a number, never text, so nothing of the context is echoed into the colour data
//          (CWE-200).
// Dependencies: std `str::contains` (two-way search, linear time) for the substring search; serde_json.
// =============================================================================

use serde_json::{json, Value};

use crate::fourth_mode_typed_output::{highlight_for, Highlight, SpanOrigin};

/// Shortest verbatim run (bytes) counted as copied from the context. Short runs ("the ", "is a") occur
/// everywhere by chance; 24 bytes is about four words.
pub const MIN_COPY_BYTES: usize = 24;
/// Default lowest token probability for yellow (below it a token is speculative). Matches the L9 escalation
/// threshold `crate::confidence::LOW_TOP1`.
pub const YELLOW_MIN: f32 = 0.5;
/// Most context bytes searched for copies (the rest of a very long prompt is not searched: such spans stay
/// yellow or red, never wrongly green).
pub const MAX_CONTEXT_BYTES: usize = 1 << 20;
/// Longest copy run tracked; a longer run is restarted (it stays green as long as each part is found).
pub const MAX_RUN_BYTES: usize = 64 * 1024;

/// Most emitted tokens waiting for their text to be released (the stream gate holds at most a few lines).
pub const MAX_QUEUED_TOKENS: usize = 65_536;

/// Minimum of two optional probabilities where `None` (unknown) wins: unknown anywhere makes the piece unknown.
fn min_opt(a: Option<f32>, b: Option<f32>) -> Option<f32> {
    match (a, b) {
        (Some(x), Some(y)) => Some(x.min(y)),
        _ => None,
    }
}

/// Colour state for one streamed reply.
#[derive(Debug)]
pub struct EpistemicStream {
    context: String,
    yellow_min: f32,
    /// Answer text sent so far, kept only from the start of the current copy run (bounded by MAX_RUN_BYTES).
    run: String,
    /// Code point where `run` starts in the stream, when a copy run is open.
    run_start: Option<u64>,
    /// Code points sent so far.
    sent: u64,
    /// Number of the current copy run (0 = none yet); spans of two different runs are never merged.
    run_id: u64,
    /// Emitted tokens whose text is not fully released yet: (code points still unreleased, probability). The
    /// stream gate may hold text back or release it in other cuts than the tokens, so each released piece takes
    /// the probability of every token whose text it overlaps. Bounded: at most MAX_QUEUED_TOKENS entries.
    queue: std::collections::VecDeque<(u64, Option<f32>)>,
    /// Probability folded in from tokens that produced no text yet (a partial UTF-8 character): it joins the next
    /// token that does (that token's text holds their bytes).
    carry: Option<Option<f32>>,
}

/// Lowercase colour word for the wire.
fn word(h: Highlight) -> &'static str {
    match h {
        Highlight::Green => "green",
        Highlight::Yellow => "yellow",
        Highlight::Red => "red",
    }
}

impl EpistemicStream {
    /// Starts a stream. `context` is every message text the caller sent, joined; only the first
    /// MAX_CONTEXT_BYTES bytes are searched. `yellow_min` must be finite in 0..=1 (else the default is used).
    pub fn new(context: &str, yellow_min: f32) -> Self {
        let mut cut = context.len().min(MAX_CONTEXT_BYTES);
        while !context.is_char_boundary(cut) {
            cut -= 1;
        }
        let ym = if yellow_min.is_finite() && (0.0..=1.0).contains(&yellow_min) {
            yellow_min
        } else {
            YELLOW_MIN
        };
        Self {
            context: context[..cut].to_string(),
            yellow_min: ym,
            run: String::new(),
            run_start: None,
            sent: 0,
            run_id: 0,
            queue: std::collections::VecDeque::new(),
            carry: None,
        }
    }

    /// Records one emitted token: its text piece (as the engine emitted it) and its probability (`None` = unknown,
    /// counted as red).
    pub fn observe(&mut self, token_text: &str, p: Option<f32>) {
        // SECURITY: a non-finite or missing probability never makes text look confident (CWE-754).
        let p = p.filter(|v| v.is_finite());
        let p = match self.carry.take() {
            None => p,
            Some(c) => min_opt(c, p),
        };
        let n = token_text.chars().count() as u64;
        if n == 0 {
            self.carry = Some(p);
            return;
        }
        if self.queue.len() >= MAX_QUEUED_TOKENS {
            // SECURITY: bounded (CWE-400). Merge into the newest entry instead of growing; min keeps it honest.
            if let Some(last) = self.queue.back_mut() {
                last.0 += n;
                last.1 = min_opt(last.1, p);
            }
            return;
        }
        self.queue.push_back((n, p));
    }

    /// Cuts the next released `piece` at token boundaries: one segment per (part of a) token, with that token's
    /// probability. Text beyond what was observed becomes one segment with no probability (fail closed: red).
    fn token_segments(&mut self, piece: &str) -> Vec<(String, Option<f32>)> {
        let mut out = Vec::new();
        let mut chars = piece.chars().peekable();
        while chars.peek().is_some() {
            let Some(front) = self.queue.front_mut() else {
                out.push((chars.by_ref().collect(), None));
                break;
            };
            let seg: String = chars.by_ref().take(front.0 as usize).collect();
            let took = seg.chars().count() as u64;
            out.push((seg, front.1));
            front.0 -= took;
            if front.0 == 0 {
                self.queue.pop_front();
            }
        }
        out
    }

    fn in_context(&self, s: &str) -> bool {
        !s.is_empty() && self.context.contains(s)
    }

    /// Colours one released text piece, token by token. Returns its spans in stream order (adjacent spans of one
    /// colour merged; at most one span per token, plus one span re-colouring the earlier part of a copy run that
    /// started in a previous piece). Later spans override earlier ones where they overlap.
    pub fn push(&mut self, piece: &str) -> Vec<Value> {
        if piece.is_empty() {
            return Vec::new();
        }
        let piece_start = self.sent;
        // (start, end, colour, origin, p, copy run id)
        let mut cols: Vec<(u64, u64, Highlight, &'static str, Option<f32>, u64)> = Vec::new();
        let mut back: Option<(u64, u64)> = None; // (run start before this piece, run id)
        for (seg, p) in self.token_segments(piece) {
            let start = self.sent;
            let end = start + seg.chars().count() as u64;
            self.sent = end;
            // Copy run: extend the open run if run+segment is still verbatim in the context, else try the segment.
            let mut extended = false;
            if self.run_start.is_some() && self.run.len() + seg.len() <= MAX_RUN_BYTES {
                let mut cand = String::with_capacity(self.run.len() + seg.len());
                cand.push_str(&self.run);
                cand.push_str(&seg);
                if self.in_context(&cand) {
                    self.run = cand;
                    extended = true;
                }
            }
            if !extended {
                if self.in_context(&seg) {
                    self.run = seg.clone();
                    self.run_start = Some(start);
                    self.run_id += 1;
                } else {
                    self.run.clear();
                    self.run_start = None;
                }
            }
            let copied = self.run_start.is_some()
                && self.run.len() >= MIN_COPY_BYTES
                && self.run.chars().any(|c| c.is_alphanumeric());
            if copied {
                let rs = self.run_start.unwrap_or(start);
                // Re-colour the run's earlier segments in this piece, and remember the part before this piece.
                for c in cols.iter_mut().filter(|c| c.0 >= rs) {
                    c.2 = Highlight::Green;
                    c.3 = "copy_span";
                    c.5 = self.run_id;
                }
                if rs < piece_start {
                    back = Some((rs, self.run_id));
                }
                cols.push((
                    start,
                    end,
                    highlight_for(&SpanOrigin::CopySpan, self.yellow_min),
                    "copy_span",
                    p,
                    self.run_id,
                ));
            } else {
                let origin = SpanOrigin::Inferred {
                    p_supported: p.unwrap_or(f32::NAN),
                };
                cols.push((
                    start,
                    end,
                    highlight_for(&origin, self.yellow_min),
                    "inferred",
                    p,
                    0,
                ));
            }
        }
        let mut merged: Vec<(u64, u64, Highlight, &'static str, Option<f32>, u64)> = Vec::new();
        for c in cols {
            match merged.last_mut() {
                // Same colour and origin, and for copies the same run (two runs side by side are not one copy).
                Some(m) if m.1 == c.0 && m.2 == c.2 && m.3 == c.3 && m.5 == c.5 => {
                    m.1 = c.1;
                    m.4 = min_opt(m.4, c.4);
                }
                _ => merged.push(c),
            }
        }
        let mut out = Vec::with_capacity(merged.len() + 1);
        if let Some((rs, id)) = back {
            // The copy run started in an earlier piece: one green span from its start up to the green text here.
            let first_end = merged
                .iter()
                .find(|m| m.5 == id)
                .map(|m| m.1)
                .unwrap_or(piece_start);
            out.push(json!({ "start": rs, "end": first_end, "h": "green", "o": "copy_span" }));
            if let Some(m) = merged.iter_mut().find(|m| m.5 == id) {
                m.0 = first_end; // folded into the span above
            }
        }
        for (a, b, h, o, p, _) in merged {
            if a >= b {
                continue;
            }
            let mut s = json!({ "start": a, "end": b, "h": word(h), "o": o });
            if let Some(v) = p {
                s["p"] = json!(v);
            }
            out.push(s);
        }
        out
    }
}

/// Joins the message texts the copy check searches: system, user and tool messages (the model's own earlier
/// answers are not "given" context, so copying them is not counted as green).
pub fn context_of<'a>(messages: impl IntoIterator<Item = (&'a str, &'a str)>) -> String {
    let mut out = String::new();
    for (role, text) in messages {
        if matches!(role, "system" | "user" | "tool") {
            if out.len() >= MAX_CONTEXT_BYTES {
                break;
            }
            out.push_str(text);
            out.push('\n');
        }
    }
    out
}
