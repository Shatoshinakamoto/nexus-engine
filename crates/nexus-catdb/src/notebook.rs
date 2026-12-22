//! File: crates/nexus-catdb/src/notebook.rs
//!
//! Security references in this file: CWE-89, CWE-918, CWE-601, CWE-400, OWASP LLM09, CWE-117, CWE-150, OWASP LLM01 (cited in the comments below).
//!
//! Purpose: the **notebook view** (plan row NTI-107, found by the NTI-65 study): the person picks catdb documents
//! and/or categories as sources, asks a question, and a LOCAL model answers from those sources only. Citations are
//! attached by the system, never trusted from the model: a sentence is cited to a shown passage only when that
//! passage holds all its exact spans (numbers with units, `code`, "quoted text") and at least 60% of its claim
//! words that the question did not already contain. A sentence no shown passage supports is kept and marked
//! "not found in your sources" (shown, not hidden), so a right but loosely worded answer is not lost and the person
//! sees what is unsupported. An overview (a short summary of the picked sources) can be read aloud by the runtime's
//! native `/v1/audio/speech` voice.
//!
//! Inputs and trust boundaries:
//! - The catdb passages (the person's own taught text, but possibly from untrusted documents or web pages).
//! - The question (the person's) and the source picks (names and category paths).
//! - The model's answer: UNTRUSTED (a model can invent facts or labels, or repeat an injection from a passage).
//!
//! Outputs: a [`NotebookAnswer`] (sentences, each with an optional system citation, plus the shown passages with
//! their database ids so a citation can open its passage), and optionally WAV bytes from the local voice.
//!
//! Security controls:
//! - Retrieval reads only the picked sources (parameterized SQL, CWE-89); the model sees nothing else.
//! - Local only: model and voice calls go through [`LoopbackChat`] (plain HTTP to 127.0.0.1 / localhost / [::1], no
//!   proxy, no redirects, bounded time and body: CWE-918, CWE-601, CWE-400). Documents never leave the machine.
//! - Model-written labels are stripped and ignored; every citation points at a passage the system showed and that
//!   contains the sentence's facts (OWASP LLM09 misinformation). Unsupported sentences are marked, never presented
//!   as cited.
//! - The model's answer is length-capped and stripped of control characters before it is shown (CWE-117/CWE-150).
//! - Passages are put between fixed markers in the prompt as data; attribution, not the prompt, is the control
//!   (OWASP LLM01).
//! - Caps: 32 source picks, 2,000 candidate passages, 2,000-character question, 600-character speech input.
//!
//! Dependencies: rusqlite, serde, serde_json, ureq (all already used by this crate; no new crate).

use std::collections::{BTreeSet, HashMap, HashSet};

use rusqlite::params;
use serde::Serialize;

use crate::db::{parse_category, sq, CatDb};
use crate::model_summary::{LoopbackChat, Summarizer};
use crate::CatDbError;

/// Most source picks (documents + categories) in one notebook.
pub const MAX_PICKS: usize = 32;
/// Most candidate passages read from the picked sources.
pub const MAX_CANDIDATES: usize = 2000;
/// Passages shown to the model (NTI-114: up to 6 passages within the same 6,000-char prompt budget).
pub const SHOWN: usize = 6;
/// Longest question (characters).
pub const MAX_QUESTION: usize = 2000;
/// Characters of each shown passage put into the prompt.
pub const PASSAGE_CHARS: usize = 1000;
/// Longest answer kept from the model (characters).
pub const MAX_ANSWER_CHARS: usize = 4000;
/// Share of a sentence's claim words a passage must hold to be cited (NTI-65: chosen in sample).
pub const SUPPORT_SHARE: f64 = 0.6;
/// Longest text sent to the native voice (its own limit is 600 characters).
pub const MAX_SPEECH_CHARS: usize = 600;
/// Largest audio answer read (bytes).
const MAX_AUDIO_BYTES: u64 = 64 << 20;
/// The answer a model gives when the sources do not hold the answer.
pub const REFUSAL: &str = "Not in the sources.";

/// What the person picked: whole documents (by the name they were taught under) and/or category sub-trees.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Sources {
    /// Document names as taught (`teach_markdown` name; its parts `name#part-N` are included).
    pub documents: Vec<String>,
    /// Category paths such as `docs/features` (the sub-tree is included).
    pub categories: Vec<String>,
}

/// One passage shown to the model, with its database id so a citation can open it.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct ShownPassage {
    /// `S1`..`S6` (see [`SHOWN`]), the label used in the answer.
    pub label: String,
    /// Passage id in this catdb (`nexus-catdb notebook passage ID`).
    pub id: i64,
    /// Source label (document name or `name#part-N`).
    pub source: String,
    /// Category path.
    pub category: String,
    /// The passage text as shown to the model.
    pub text: String,
}

/// One answer sentence. `cite` is set only by the system, when a shown passage supports the sentence.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct AnswerSentence {
    pub text: String,
    /// Label of the supporting shown passage (`S2`), or None = "not found in your sources".
    pub cite: Option<String>,
    /// Database id of that passage.
    pub passage_id: Option<i64>,
}

/// A notebook answer.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct NotebookAnswer {
    pub question: String,
    /// True when the model said the sources do not hold the answer, or nothing in the sources matched.
    pub refused: bool,
    pub sentences: Vec<AnswerSentence>,
    pub shown: Vec<ShownPassage>,
    /// Model id that wrote the text.
    pub model: String,
}

impl NotebookAnswer {
    /// Sentences with a system citation.
    pub fn cited(&self) -> usize {
        self.sentences.iter().filter(|s| s.cite.is_some()).count()
    }

    /// Markdown for a terminal or a chat: cited sentences carry `[S1]`, unsupported ones the marker, then sources.
    pub fn to_markdown(&self) -> String {
        let mut out = String::new();
        if self.refused {
            out.push_str(REFUSAL);
            out.push('\n');
        } else {
            for s in &self.sentences {
                match &s.cite {
                    Some(l) => out.push_str(&format!("{} [{l}]\n", s.text)),
                    None => out.push_str(&format!("{} _(not found in your sources)_\n", s.text)),
                }
            }
        }
        if !self.shown.is_empty() {
            out.push_str("\nSources:\n");
            for p in &self.shown {
                out.push_str(&format!(
                    "- [{}] {} ({}, passage {})\n",
                    p.label, p.source, p.category, p.id
                ));
            }
        }
        out
    }

    /// The text to read aloud: cited sentences only, whole sentences up to [`MAX_SPEECH_CHARS`].
    pub fn speech_text(&self) -> String {
        let mut out = String::new();
        for s in self.sentences.iter().filter(|s| s.cite.is_some()) {
            let add = if out.is_empty() {
                s.text.clone()
            } else {
                format!(" {}", s.text)
            };
            if out.chars().count() + add.chars().count() > MAX_SPEECH_CHARS {
                break;
            }
            out.push_str(&add);
        }
        out
    }
}

/// Words never used for matching.
const STOP: &[&str] = &[
    "a", "an", "the", "of", "to", "in", "on", "for", "and", "or", "is", "are", "be", "by", "with",
    "what", "which", "how", "does", "do", "it", "its", "at", "as", "from", "that", "this", "when",
    "where", "who", "whom", "into", "than", "then", "there", "these", "those", "can", "not", "no",
    "yes", "per", "one", "each",
];

/// Lower-case word tokens (letters, digits, `_`, `-`, and a `.` only between word characters), stop words removed.
/// ("KiB." -> "kib", "v1.2" stays one token.)
pub fn words(text: &str) -> Vec<String> {
    let chars: Vec<char> = text.chars().flat_map(char::to_lowercase).collect();
    let mut out = Vec::new();
    let mut cur = String::new();
    for (i, &c) in chars.iter().enumerate() {
        let inner = c == '_' || c == '-';
        let dot =
            c == '.' && !cur.is_empty() && chars.get(i + 1).is_some_and(|n| n.is_alphanumeric());
        if c.is_alphanumeric() || (!cur.is_empty() && (inner || dot)) {
            cur.push(c);
        } else if !cur.is_empty() {
            out.push(std::mem::take(&mut cur));
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out.retain(|w| !STOP.contains(&w.as_str()));
    out
}

/// Exact spans a supporting passage must contain: `code`, "quoted text", and numbers with an optional unit.
pub fn exact_spans(sentence: &str) -> Vec<String> {
    let mut out = Vec::new();
    for (open, close) in [('`', '`'), ('"', '"'), ('\u{201c}', '\u{201d}')] {
        let mut rest = sentence;
        while let Some(a) = rest.find(open) {
            let after = &rest[a + open.len_utf8()..];
            let Some(b) = after.find(close) else { break };
            let span = after[..b].trim();
            if !span.is_empty() {
                out.push(span.to_lowercase());
            }
            rest = &after[b + close.len_utf8()..];
        }
    }
    let chars: Vec<char> = sentence.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        let starts = chars[i].is_ascii_digit() && (i == 0 || !chars[i - 1].is_alphanumeric());
        if !starts {
            i += 1;
            continue;
        }
        let mut j = i;
        while j < chars.len()
            && (chars[j].is_ascii_digit()
                || ((chars[j] == ',' || chars[j] == '.')
                    && chars.get(j + 1).is_some_and(|c| c.is_ascii_digit())))
        {
            j += 1;
        }
        let mut span: String = chars[i..j].iter().collect();
        // An optional unit right after the number ("32 KiB", "45%").
        let tail: String = chars[j..chars.len().min(j + 5)].iter().collect();
        for unit in [" KiB", " MiB", " GiB", "KiB", "MiB", "GiB", "%"] {
            if tail.starts_with(unit)
                && !tail[unit.len()..].starts_with(|c: char| c.is_alphanumeric())
            {
                span.push_str(unit);
                j += unit.chars().count();
                break;
            }
        }
        out.push(span.to_lowercase());
        i = j.max(i + 1);
    }
    out
}

/// Splits an answer into sentences at `.`, `!`, `?` or `]` followed by space and a capital, a quote, a backtick or
/// `(`; model labels such as `[S1]` are removed first.
pub fn split_sentences(answer: &str) -> Vec<String> {
    let clean = strip_labels(answer);
    let chars: Vec<char> = clean.chars().collect();
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        cur.push(c);
        if matches!(c, '.' | '!' | '?') && chars.get(i + 1).is_some_and(|n| n.is_whitespace()) {
            let mut k = i + 1;
            while k < chars.len() && chars[k].is_whitespace() {
                k += 1;
            }
            if chars
                .get(k)
                .is_some_and(|n| n.is_uppercase() || matches!(n, '`' | '"' | '(' | '\u{201c}'))
            {
                out.push(cur.trim().to_string());
                cur.clear();
                i = k;
                continue;
            }
        }
        i += 1;
    }
    if !cur.trim().is_empty() {
        out.push(cur.trim().to_string());
    }
    out.retain(|s| !s.is_empty());
    out
}

/// Removes `[S1]`-style labels (any digits) the model wrote; they are never trusted.
fn strip_labels(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(a) = rest.find("[S") {
        let after = &rest[a + 2..];
        let digits = after.bytes().take_while(u8::is_ascii_digit).count();
        if digits > 0 && after[digits..].starts_with(']') {
            out.push_str(rest[..a].trim_end_matches(' '));
            rest = &after[digits + 1..];
        } else {
            out.push_str(&rest[..a + 2]);
            rest = after;
        }
    }
    out.push_str(rest);
    out
}

/// System-side attribution (NTI-65 "attributed" mode, kept unchanged except that unsupported sentences are kept
/// and marked): returns each sentence with the best supporting shown passage, if any.
pub fn attribute(answer: &str, shown: &[ShownPassage], question: &str) -> Vec<AnswerSentence> {
    let qwords: HashSet<String> = words(question).into_iter().collect();
    let passages: Vec<(String, HashSet<String>)> = shown
        .iter()
        .map(|p| (p.text.to_lowercase(), words(&p.text).into_iter().collect()))
        .collect();
    let mut out = Vec::new();
    for sent in split_sentences(answer) {
        if sent.to_lowercase().contains("not in the sources") {
            continue;
        }
        let exact = exact_spans(&sent);
        let claim: HashSet<String> = words(&sent)
            .into_iter()
            .filter(|w| !qwords.contains(w))
            .collect();
        let mut best: Option<(usize, f64)> = None;
        for (i, (lower, pw)) in passages.iter().enumerate() {
            if !exact.iter().all(|e| lower.contains(e.as_str())) {
                continue;
            }
            let share = if claim.is_empty() {
                if exact.is_empty() {
                    0.0
                } else {
                    1.0
                }
            } else {
                claim.iter().filter(|w| pw.contains(*w)).count() as f64 / claim.len() as f64
            };
            if best.is_none_or(|(_, b)| share > b) {
                best = Some((i, share));
            }
        }
        let cited = best.filter(|&(_, s)| s >= SUPPORT_SHARE).map(|(i, _)| i);
        out.push(AnswerSentence {
            text: sent,
            cite: cited.map(|i| shown[i].label.clone()),
            passage_id: cited.map(|i| shown[i].id),
        });
    }
    out
}

/// Words for ranking (NTI-148): [`words`] plus the parts of hyphen and underscore words, so a question about "section"
/// matches "per-section" and "records" matches "MAX_RECORDS". The joined word is kept too.
fn rank_words(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    for w in words(text) {
        if w.contains(['-', '_']) {
            out.extend(
                w.split(['-', '_'])
                    .filter(|p| p.chars().count() > 1 && !STOP.contains(p))
                    .map(str::to_string),
            );
        }
        out.push(w);
    }
    out
}

/// BM25 ranking of candidate passages for a query (k1 1.2, b 0.75; NTI-114: heading words count 3x more).
fn bm25_top(cands: &[(i64, String, String, String)], query: &str, k: usize) -> Vec<usize> {
    let tfs: Vec<HashMap<String, usize>> = cands
        .iter()
        .map(|(_, _, _, text)| {
            let mut m = HashMap::new();
            for line in text.lines() {
                let t = line.trim_start();
                let weight = if t.starts_with('#') { 3 } else { 1 };
                for w in rank_words(t) {
                    *m.entry(w).or_insert(0) += weight;
                }
            }
            m
        })
        .collect();
    let lens: Vec<f64> = tfs
        .iter()
        .map(|t| t.values().sum::<usize>() as f64)
        .collect();
    let avg = lens.iter().sum::<f64>() / (lens.len().max(1) as f64);
    let n = cands.len() as f64;
    let mut df: HashMap<&str, usize> = HashMap::new();
    for t in &tfs {
        for w in t.keys() {
            *df.entry(w.as_str()).or_insert(0) += 1;
        }
    }
    let q: Vec<String> = rank_words(query);
    let mut scored: Vec<(f64, usize)> = tfs
        .iter()
        .enumerate()
        .map(|(i, tf)| {
            let s: f64 = q
                .iter()
                .filter_map(|w| {
                    let f = *tf.get(w)? as f64;
                    let c = *df.get(w.as_str())? as f64;
                    let idf = (1.0 + (n - c + 0.5) / (c + 0.5)).ln();
                    Some(idf * f * 2.2 / (f + 1.2 * (0.25 + 0.75 * lens[i] / avg.max(1.0))))
                })
                .sum();
            (s, i)
        })
        .filter(|(s, _)| *s > 0.0)
        .collect();
    scored.sort_by(|a, b| b.0.total_cmp(&a.0).then(a.1.cmp(&b.1)));
    scored.into_iter().take(k).map(|(_, i)| i).collect()
}

/// The prompt (the NTI-65 study's wording; the labels it asks for are stripped and replaced by the system's).
pub fn prompt(question: &str, shown: &[ShownPassage]) -> String {
    let ps: Vec<String> = shown
        .iter()
        .map(|p| format!("[{}] ({})\n{}", p.label, p.source, p.text))
        .collect();
    format!(
        "Answer the question using ONLY the passages below. Write 1 to 3 short sentences. End every sentence with the \
         passage label it comes from, like [S1]. If the passages do not contain the answer, reply exactly: {REFUSAL}\
         \n\nPASSAGES:\n{}\n\nQUESTION: {question}\nANSWER:",
        ps.join("\n\n")
    )
}

/// Control characters (other than newline and tab) removed, length capped.
fn clean_answer(text: &str) -> String {
    text.chars()
        .filter(|c| !c.is_control() || *c == '\n' || *c == '\t')
        .take(MAX_ANSWER_CHARS)
        .collect::<String>()
        .replace(['\n', '\t'], " ")
}

impl CatDb {
    /// Candidate passages of the picked sources: `(id, category, source, text)`, oldest first, de-duplicated.
    ///
    /// Errors: `no_sources` (nothing picked), `too_many_sources`, `bad_category` (from `parse_category`).
    ///
    /// Security: one parameterized query per pick (CWE-89); a document pick matches its exact name or its
    /// `name#part-N` parts by prefix comparison, never by LIKE patterns (no wildcard injection).
    pub fn notebook_passages(
        &self,
        sources: &Sources,
    ) -> Result<Vec<(i64, String, String, String)>, CatDbError> {
        if sources.documents.is_empty() && sources.categories.is_empty() {
            return Err(CatDbError("no_sources"));
        }
        if sources.documents.len() + sources.categories.len() > MAX_PICKS {
            return Err(CatDbError("too_many_sources"));
        }
        let con = self.conn();
        let mut seen = BTreeSet::new();
        let mut out = Vec::new();
        let mut push = |row: (i64, String, String, String), out: &mut Vec<_>| {
            if out.len() < MAX_CANDIDATES && seen.insert(row.0) {
                out.push(row);
            }
        };
        let map = |r: &rusqlite::Row| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?));
        for c in &sources.categories {
            let prefix = parse_category(c)?.join("/");
            let mut st = con
                .prepare(
                    "SELECT p.id, n.path, p.source, p.text FROM passage p JOIN node n ON n.id = p.node \
                     WHERE n.path = ?1 OR substr(n.path, 1, length(?1) + 1) = ?1 || '/' ORDER BY p.id LIMIT ?2",
                )
                .map_err(sq)?;
            for row in st
                .query_map(params![prefix, MAX_CANDIDATES as i64], map)
                .map_err(sq)?
            {
                push(row.map_err(sq)?, &mut out);
            }
        }
        for d in &sources.documents {
            let name: String = d.chars().filter(|c| !c.is_control()).take(512).collect();
            let mut st = con
                .prepare(
                    "SELECT p.id, n.path, p.source, p.text FROM passage p JOIN node n ON n.id = p.node \
                     WHERE p.source = ?1 OR substr(p.source, 1, length(?1) + 6) = ?1 || '#part-' ORDER BY p.id \
                     LIMIT ?2",
                )
                .map_err(sq)?;
            for row in st
                .query_map(params![name.trim(), MAX_CANDIDATES as i64], map)
                .map_err(sq)?
            {
                push(row.map_err(sq)?, &mut out);
            }
        }
        Ok(out)
    }

    /// Answers `question` from the picked sources with a local model and system-attached citations.
    ///
    /// Errors: `no_sources`, `too_many_sources`, `bad_category`, `empty_question`, `question_too_long`, and the
    /// model errors (`model_unreachable`, `model_error`). No match in the sources is a refusal, not an error.
    pub fn notebook_ask(
        &self,
        sources: &Sources,
        question: &str,
        chat: &dyn Summarizer,
    ) -> Result<NotebookAnswer, CatDbError> {
        let ans = self.notebook_prepare_ask(sources, question, &chat.model())?;
        notebook_finish(ans, chat)
    }

    /// The database half of [`CatDb::notebook_ask`]: checks the question and picks the shown passages, without
    /// calling a model. The runtime runs this under its catdb lock and [`notebook_finish`] after releasing it, so a
    /// slow model never holds the lock (the chat route takes the same lock for its context: no deadlock).
    pub fn notebook_prepare_ask(
        &self,
        sources: &Sources,
        question: &str,
        model: &str,
    ) -> Result<NotebookAnswer, CatDbError> {
        let question = question.trim();
        if question.is_empty() {
            return Err(CatDbError("empty_question"));
        }
        if question.chars().count() > MAX_QUESTION {
            return Err(CatDbError("question_too_long"));
        }
        let cands = self.notebook_passages(sources)?;
        let top = bm25_top(&cands, question, SHOWN);
        Ok(NotebookAnswer {
            question: question.to_string(),
            refused: true,
            sentences: Vec::new(),
            shown: shown_from(&cands, &top, question),
            model: model.to_string(),
        })
    }

    /// A short overview of the picked sources: the first passage of up to four picked documents (or the first four
    /// passages), summarized by the model, with system citations like an answer.
    pub fn notebook_overview(
        &self,
        sources: &Sources,
        chat: &dyn Summarizer,
    ) -> Result<NotebookAnswer, CatDbError> {
        let ans = self.notebook_prepare_overview(sources, &chat.model())?;
        notebook_finish(ans, chat)
    }

    /// The database half of [`CatDb::notebook_overview`] (see [`CatDb::notebook_prepare_ask`]).
    pub fn notebook_prepare_overview(
        &self,
        sources: &Sources,
        model: &str,
    ) -> Result<NotebookAnswer, CatDbError> {
        let cands = self.notebook_passages(sources)?;
        let mut picked = Vec::new();
        let mut docs = BTreeSet::new();
        for (i, (_, _, src, _)) in cands.iter().enumerate() {
            let doc = src.split("#part-").next().unwrap_or(src).to_string();
            if docs.insert(doc) {
                picked.push(i);
            }
            if picked.len() == SHOWN {
                break;
            }
        }
        Ok(NotebookAnswer {
            question: OVERVIEW_QUESTION.to_string(),
            refused: true,
            sentences: Vec::new(),
            shown: shown_from(&cands, &picked, OVERVIEW_QUESTION),
            model: model.to_string(),
        })
    }
}

/// The question an overview asks.
pub const OVERVIEW_QUESTION: &str =
    "Give a short overview of what these sources say, in 3 to 5 sentences.";

/// The model half of an answer: asks the local model about the prepared (shown) passages and attaches system
/// citations. Needs no database. Nothing shown means a refusal without a model call.
///
/// Security: the model's answer is untrusted; it is cleaned ([`clean_answer`]) and every citation comes from
/// [`attribute`], never from the model (OWASP LLM09).
pub fn notebook_finish(
    mut ans: NotebookAnswer,
    chat: &dyn Summarizer,
) -> Result<NotebookAnswer, CatDbError> {
    if ans.shown.is_empty() {
        return Ok(ans);
    }
    let raw = clean_answer(&chat.complete(&prompt(&ans.question, &ans.shown))?);
    ans.sentences = attribute(&raw, &ans.shown, &ans.question);
    ans.refused = ans.sentences.is_empty();
    Ok(ans)
}

/// The part of a long passage shown to the model (NTI-146). A passage over `max` chars used to be cut at its start, so
/// the sentence holding the asked number or name could be dropped although the right passage was picked. Now the
/// window is built around the sentence that shares the most words with the question (a number or a code word the
/// question names counts double), keeps a leading heading line, and stays in the original order. A short passage is
/// returned unchanged; with no overlap the start is kept (the old behaviour).
///
/// Security: pure string work on already-stored text, output capped at `max` chars (CWE-400); no new text is made.
pub fn window(text: &str, query: &str, max: usize) -> String {
    if text.chars().count() <= max {
        return text.to_string();
    }
    // Segments: lines, then sentences inside a line (split after ". ", "! ", "? ").
    let mut segs: Vec<&str> = Vec::new();
    for line in text.split_inclusive('\n') {
        let mut start = 0;
        let b = line.as_bytes();
        for i in 0..b.len().saturating_sub(1) {
            if matches!(b[i], b'.' | b'!' | b'?') && b[i + 1] == b' ' {
                segs.push(&line[start..=i + 1]);
                start = i + 2;
            }
        }
        if start < line.len() {
            segs.push(&line[start..]);
        }
    }
    let q = words(query);
    let score = |seg: &str| -> usize {
        let w = words(seg);
        q.iter()
            .filter(|x| w.contains(x))
            .map(|x| {
                if x.chars().any(|c| c.is_ascii_digit()) {
                    2
                } else {
                    1
                }
            })
            .sum()
    };
    let (best, top) = segs
        .iter()
        .enumerate()
        .map(|(i, s)| (i, score(s)))
        .fold((0, 0), |a, b| if b.1 > a.1 { b } else { a });
    if top == 0 {
        return text.chars().take(max).collect();
    }
    let heading = segs
        .first()
        .filter(|s| s.trim_start().starts_with('#') && best > 0)
        .copied();
    let mut budget = max.saturating_sub(heading.map_or(0, |h| h.chars().count()));
    let (mut lo, mut hi) = (best, best + 1);
    let len = |i: usize| segs[i].chars().count();
    if len(best) > budget {
        let cut: String = segs[best].chars().take(budget).collect();
        return format!("{}{cut}", heading.unwrap_or(""));
    }
    budget -= len(best);
    loop {
        let before = if lo > 0 && !(heading.is_some() && lo == 1) {
            Some(lo - 1)
        } else {
            None
        };
        let after = if hi < segs.len() { Some(hi) } else { None };
        match (before, after) {
            (Some(b), Some(a))
                if len(a) <= budget && (len(b) > budget || score(segs[a]) >= score(segs[b])) =>
            {
                budget -= len(a);
                hi += 1;
            }
            (Some(b), _) if len(b) <= budget => {
                budget -= len(b);
                lo -= 1;
            }
            (_, Some(a)) if len(a) <= budget => {
                budget -= len(a);
                hi += 1;
            }
            _ => break,
        }
    }
    let body: String = segs[lo..hi].concat();
    match heading {
        Some(h) if lo > 0 => format!("{h}{body}"),
        _ => body,
    }
}

/// Builds the shown passages (labels `S1`..) from candidate indexes.
fn shown_from(
    cands: &[(i64, String, String, String)],
    idx: &[usize],
    query: &str,
) -> Vec<ShownPassage> {
    idx.iter()
        .enumerate()
        .map(|(n, &i)| {
            let (id, cat, src, text) = &cands[i];
            ShownPassage {
                label: format!("S{}", n + 1),
                id: *id,
                source: src.clone(),
                category: cat.clone(),
                text: window(text, query, PASSAGE_CHARS),
            }
        })
        .collect()
}

/// Reads `text` aloud with the runtime's native voice: `POST {base}/v1/audio/speech`, WAV bytes back.
///
/// Errors: `empty_text`, `voice_unavailable` (no speech backend installed: HTTP 503), `voice_error`,
/// `model_unreachable`.
///
/// Security: the same loopback-only client as the model ([`LoopbackChat`]: no proxy, no redirects, bounded time),
/// audio capped at 64 MiB (CWE-400); the text is capped at [`MAX_SPEECH_CHARS`].
pub fn speak(chat: &LoopbackChat, voice: &str, text: &str) -> Result<Vec<u8>, CatDbError> {
    let text: String = text.chars().take(MAX_SPEECH_CHARS).collect();
    if text.trim().is_empty() {
        return Err(CatDbError("empty_text"));
    }
    let voice: String = voice
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || "_.:-".contains(*c))
        .take(64)
        .collect();
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .proxy(None)
        .max_redirects(0)
        .http_status_as_error(false)
        .timeout_global(Some(chat.timeout()))
        .build()
        .into();
    let body = serde_json::json!({
        "model": chat.model(), "input": text, "voice": if voice.is_empty() { "default".into() } else { voice },
        "response_format": "wav",
    })
    .to_string();
    let mut res = agent
        .post(&format!("{}/v1/audio/speech", chat.base()))
        .header("Content-Type", "application/json")
        .send(body)
        .map_err(|_| CatDbError("model_unreachable"))?;
    if res.status().as_u16() == 503 {
        return Err(CatDbError("voice_unavailable"));
    }
    if !res.status().is_success() {
        return Err(CatDbError("voice_error"));
    }
    let bytes = res
        .body_mut()
        .with_config()
        .limit(MAX_AUDIO_BYTES)
        .read_to_vec()
        .map_err(|_| CatDbError("voice_error"))?;
    if bytes.len() < 12 || &bytes[..4] != b"RIFF" || &bytes[8..12] != b"WAVE" {
        return Err(CatDbError("voice_error"));
    }
    Ok(bytes)
}

/// NTI-114: formats a notebook overview for speech, prefixing uncited sentences with "Not checked:".
pub fn overview_speech_text(ans: &NotebookAnswer) -> String {
    let mut parts = Vec::new();
    for s in &ans.sentences {
        let t = s.text.trim();
        if t.is_empty() {
            continue;
        }
        if s.cite.is_some() {
            parts.push(t.to_string());
        } else {
            parts.push(format!("Not checked: {t}"));
        }
    }
    parts.join(" ").chars().take(MAX_SPEECH_CHARS).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Fixed(&'static str);
    impl Summarizer for Fixed {
        fn model(&self) -> String {
            "test-model".into()
        }
        fn complete(&self, _prompt: &str) -> Result<String, CatDbError> {
            Ok(self.0.to_string())
        }
    }

    /// A fresh scratch folder per test (removed by `Scratch`'s drop).
    struct Scratch(std::path::PathBuf);
    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn db() -> (Scratch, CatDb) {
        static N: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let n = N.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let dir = std::env::temp_dir().join(format!("catdb-notebook-{}-{n}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let mut db = CatDb::open(dir.join("n.catdb")).unwrap();
        crate::docs::teach_markdown(
            &mut db,
            "docs/features",
            "agent-memory.md",
            "# Agent memory\n\nThe remember tool accepts at most 32 KiB of text. Write tools need `--allow-write` on \
             the server.\n",
            4000,
        )
        .unwrap();
        crate::docs::teach_markdown(
            &mut db,
            "docs/other",
            "pack.md",
            "# Pack\n\nThe pack command estimates tokens as chars/4.\n",
            4000,
        )
        .unwrap();
        (Scratch(dir), db)
    }

    fn mem() -> Sources {
        Sources {
            documents: vec!["agent-memory.md".into()],
            categories: vec![],
        }
    }

    #[test]
    fn words_and_spans() {
        assert_eq!(
            words("The KiB. limit v1.2 is_ok"),
            vec!["kib", "limit", "v1.2", "is_ok"]
        );
        assert_eq!(
            exact_spans("It takes 32 KiB and `--allow-write`."),
            vec!["--allow-write", "32 kib"]
        );
        assert_eq!(
            exact_spans("About 45% of \"quoted words\"."),
            vec!["quoted words", "45%"]
        );
        assert_eq!(
            split_sentences("One [S1]. Two `x` here [S2]. three."),
            vec!["One.", "Two `x` here. three."]
        );
    }

    #[test]
    fn citations_are_attached_by_the_system_and_unsupported_sentences_are_marked() {
        let (_d, db) = db();
        let chat = Fixed(
            "The remember tool accepts at most 32 KiB [S3]. It was written in 1999 by Ada [S1].",
        );
        let a = db
            .notebook_ask(
                &mem(),
                "What is the largest text the remember tool accepts?",
                &chat,
            )
            .unwrap();
        assert!(!a.refused);
        assert_eq!(a.sentences.len(), 2);
        // The model's [S3] label (no such passage) is ignored; the system cites the passage that holds 32 KiB.
        assert_eq!(a.sentences[0].cite.as_deref(), Some("S1"));
        let id = a.sentences[0].passage_id.unwrap();
        assert!(db.passage_text(id).unwrap().2.contains("32 KiB"));
        // The made-up sentence is kept, marked, never cited.
        assert_eq!(a.sentences[1].cite, None);
        assert!(a.to_markdown().contains("(not found in your sources)"));
        assert_eq!(a.speech_text(), "The remember tool accepts at most 32 KiB.");
    }

    #[test]
    fn only_picked_sources_are_shown() {
        let (_d, db) = db();
        let a = db
            .notebook_ask(
                &mem(),
                "How does pack estimate tokens?",
                &Fixed("chars/4 [S1]."),
            )
            .unwrap();
        // The pack document was not picked: nothing matches, refused before any model call shows it.
        assert!(a
            .shown
            .iter()
            .all(|p| p.source.starts_with("agent-memory.md")));
        let cat = Sources {
            documents: vec![],
            categories: vec!["docs/other".into()],
        };
        let b = db
            .notebook_ask(
                &cat,
                "How does pack estimate tokens?",
                &Fixed("It uses chars/4."),
            )
            .unwrap();
        assert_eq!(b.shown.len(), 1);
        assert_eq!(b.sentences[0].cite.as_deref(), Some("S1"));
    }

    #[test]
    fn refusal_and_limits() {
        let (_d, db) = db();
        let a = db
            .notebook_ask(
                &mem(),
                "Which tool accepts text?",
                &Fixed("Not in the sources."),
            )
            .unwrap();
        assert!(a.refused && a.sentences.is_empty());
        assert_eq!(
            db.notebook_ask(&Sources::default(), "q", &Fixed("x"))
                .unwrap_err()
                .0,
            "no_sources"
        );
        assert_eq!(
            db.notebook_ask(&mem(), "  ", &Fixed("x")).unwrap_err().0,
            "empty_question"
        );
        let many = Sources {
            documents: vec!["a".into(); 33],
            categories: vec![],
        };
        assert_eq!(
            db.notebook_ask(&many, "q", &Fixed("x")).unwrap_err().0,
            "too_many_sources"
        );
        // A LIKE wildcard in a document pick matches nothing (no pattern injection).
        let wild = Sources {
            documents: vec!["%".into()],
            categories: vec![],
        };
        assert!(db.notebook_passages(&wild).unwrap().is_empty());
        // Control characters from the model never reach the output.
        let c = db
            .notebook_ask(
                &mem(),
                "remember tool limit?",
                &Fixed("At most 32 KiB\u{1b}[2J."),
            )
            .unwrap();
        assert!(!c.to_markdown().contains('\u{1b}'));
    }

    #[test]
    fn overview_cites_and_speech_needs_loopback() {
        let (_d, db) = db();
        let all = Sources {
            documents: vec![],
            categories: vec!["docs".into()],
        };
        let o = db
            .notebook_overview(
                &all,
                &Fixed("The remember tool accepts at most 32 KiB. Pack estimates chars/4."),
            )
            .unwrap();
        assert_eq!(o.shown.len(), 2);
        assert_eq!(o.cited(), 2);
        assert!(LoopbackChat::new("http://192.168.1.2:1", "m", 5).is_err());
        let chat = LoopbackChat::new("http://127.0.0.1:9", "m", 5).unwrap();
        assert_eq!(speak(&chat, "v", " ").unwrap_err().0, "empty_text");
    }

    #[test]
    fn nti114_heading_boost_six_passages_and_spoken_not_checked_note() {
        assert_eq!(SHOWN, 6);
        assert_eq!(PASSAGE_CHARS, 1000);
        // Heading match outranks body-only mention.
        let cands = vec![
            (
                1,
                "docs".into(),
                "body.md".into(),
                "General notes about widgets and widgets and deployment.".into(),
            ),
            (
                2,
                "docs".into(),
                "head.md".into(),
                "# Deployment Guide\nRun the binary.".into(),
            ),
        ];
        let top = bm25_top(&cands, "deployment", 2);
        assert_eq!(top[0], 1);

        let ans = NotebookAnswer {
            question: OVERVIEW_QUESTION.into(),
            refused: false,
            sentences: vec![
                AnswerSentence {
                    text: "Pack estimates tokens.".into(),
                    cite: Some("S1".into()),
                    passage_id: Some(1),
                },
                AnswerSentence {
                    text: "This extra claim has no citation.".into(),
                    cite: None,
                    passage_id: None,
                },
            ],
            shown: Vec::new(),
            model: "m".into(),
        };
        let spoken = overview_speech_text(&ans);
        assert!(spoken.contains("Pack estimates tokens."));
        assert!(spoken.contains("Not checked: This extra claim has no citation."));
    }

    #[test]
    fn nti146_window_keeps_the_sentence_with_the_asked_number() {
        let filler = "Some general background about the tool. ".repeat(40);
        let text = format!("# Limits\n{filler}The cap is 4096 tokens per request. {filler}");
        let w = window(&text, "What is the cap in tokens per request?", 1000);
        assert!(w.chars().count() <= 1000);
        assert!(w.contains("4096 tokens"));
        assert!(w.starts_with("# Limits"));
        // Short text and no-overlap questions behave as before.
        assert_eq!(window("short text", "anything", 1000), "short text");
        let w2 = window(&text, "zebra", 1000);
        assert_eq!(w2, text.chars().take(1000).collect::<String>());
    }

    #[test]
    fn nti148_hyphen_and_underscore_words_match_their_parts() {
        let cands = vec![
            (
                1,
                "docs".into(),
                "a.md".into(),
                "General notes about parsing and caches and widgets.".into(),
            ),
            (
                2,
                "docs".into(),
                "b.md".into(),
                "Bounded: per-section record counts (`MAX_RECORDS = 256`) before any allocation."
                    .into(),
            ),
        ];
        let top = bm25_top(
            &cands,
            "How many records per section does the parser allow?",
            2,
        );
        assert_eq!(top[0], 1); // index 1 = the passage holding per-section / MAX_RECORDS
        assert_eq!(
            rank_words("per-section MAX_RECORDS"),
            ["section", "per-section", "max", "records", "max_records"]
        );
    }
}
