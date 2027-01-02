//! **Not connected (PRC-78):** no program, route or page uses this module yet; only its tests or examples do.
// =============================================================================
// File: crates/nexus-runtime/src/notebook_retrieval_bm25.rs
// Purpose: Pure-Rust, bounded notebook retrieval helpers (`NTI-107`, `NTI-114`,
//          `NTI-146`, `NTI-148`) complementing `catdb_routes.rs`:
//            - Heading-weighted BM25F-style section ranker enforcing the
//              6-passage prompt budget (`MAX_PROMPT_PASSAGES`).
//            - Sentence-level BM25 fact lookup constrained to at most 6
//              distinct passages.
//            - Strict citation-to-shown-passage attacher that strips unshown
//              or unsupported citation IDs and marks uncited sentences
//              `"not checked"`.
// Inputs / Trust Boundaries:
//   User queries, notebook sections, and draft model answers are untrusted
//   inputs checked for size, control characters, and citation membership.
// Security Controls:
//   - CWE-20 (input validation): finite bounded BM25 parameters, safe passage
//     ID validation, and ASCII control-character scrubbing.
//   - CWE-400 (resource bounds): strict caps on queries, sections, sentences,
//     prompt passages (`6`), and answer sentences.
//   - OWASP LLM09 (overreliance / hallucinated citations): refuses fabricated
//     citation IDs not present in shown passages and marks uncited sentences
//     `"not checked"`.
// Dependencies: `std`, `serde`, `thiserror`.
// =============================================================================

//! Heading-weighted section ranking, sentence-level BM25 fact lookup within a
//! 6-passage prompt budget, and strict citation attachment (`NTI-107`,
//! `NTI-114`, `NTI-146`, `NTI-148`).

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use thiserror::Error;

/// Hard prompt budget on distinct passages shown to the model (`NTI-107`).
pub const MAX_PROMPT_PASSAGES: usize = 6;
/// Hard cap on input sections accepted per call (`CWE-400`).
pub const MAX_SECTIONS: usize = 2_048;
/// Hard cap on sentences extracted per section (`CWE-400`).
pub const MAX_SENTENCES_PER_SECTION: usize = 512;
/// Hard cap on total sentences scored per lookup (`CWE-400`).
pub const MAX_TOTAL_SENTENCES: usize = 16_384;
/// Hard cap on query byte length (`CWE-400`).
pub const MAX_QUERY_BYTES: usize = 2_048;
/// Hard cap on each section body / heading byte length (`CWE-400`).
pub const MAX_TEXT_BYTES: usize = 64_000;
/// Hard cap on sentences accepted in a draft answer (`CWE-400`).
pub const MAX_ANSWER_SENTENCES: usize = 256;
/// Hard cap on passage ID byte length (`CWE-400`).
pub const MAX_PASSAGE_ID_BYTES: usize = 128;

/// Default heading term-frequency boost for section ranking.
pub const DEFAULT_HEADING_WEIGHT: f64 = 3.0;
/// Default BM25 `k1` term-saturation factor.
pub const DEFAULT_BM25_K1: f64 = 1.2;
/// Default BM25 `b` document-length normalization factor.
pub const DEFAULT_BM25_B: f64 = 0.75;
/// Marker attached to any answer sentence lacking a valid shown-passage citation.
pub const NOT_CHECKED_MARKER: &str = "not checked";

const STOPWORDS: &[&str] = &[
    "a", "an", "and", "are", "as", "at", "be", "by", "for", "from", "has", "have", "in", "is",
    "it", "of", "on", "or", "that", "the", "this", "to", "was", "were", "with",
];

/// Errors returned by notebook BM25 retrieval and citation attachment helpers.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum NotebookRetrievalError {
    #[error("query is empty or contains no searchable terms")]
    EmptyQuery,
    #[error("query exceeds maximum allowed bytes")]
    QueryTooLong,
    #[error("bounded capacity exceeded: {0}")]
    LimitExceeded(&'static str),
    #[error("invalid BM25 configuration: {0}")]
    InvalidConfig(&'static str),
    #[error("invalid passage identifier")]
    InvalidPassageId,
}

/// One notebook section submitted for heading-weighted BM25 ranking.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NotebookSection {
    pub passage_id: String,
    pub source_name: String,
    pub heading: String,
    pub body: String,
}

/// Tunable BM25 parameters bounded by [`MAX_PROMPT_PASSAGES`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Bm25Config {
    pub k1: f64,
    pub b: f64,
    pub heading_weight: f64,
    pub max_passages: usize,
}

impl Default for Bm25Config {
    fn default() -> Self {
        Self {
            k1: DEFAULT_BM25_K1,
            b: DEFAULT_BM25_B,
            heading_weight: DEFAULT_HEADING_WEIGHT,
            max_passages: MAX_PROMPT_PASSAGES,
        }
    }
}

/// Heading-weighted section ranking result.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RankedSection {
    pub passage_id: String,
    pub source_name: String,
    pub heading: String,
    pub score: f64,
    pub heading_hits: usize,
    pub body_hits: usize,
}

/// One sentence scored via BM25 within the 6-passage prompt budget.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RankedSentence {
    pub passage_id: String,
    pub sentence_index: usize,
    pub text: String,
    pub score: f64,
    pub from_heading: bool,
}

/// One passage actually shown in the model prompt (`<= MAX_PROMPT_PASSAGES`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShownPassage {
    pub passage_id: String,
    pub source_name: String,
    pub heading: String,
    pub excerpt: String,
}

/// Verification status of one sentence inside a draft notebook answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CitationStatus {
    Checked,
    NotChecked,
}

/// One sentence after strict citation-to-shown-passage validation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttachedSentence {
    pub text: String,
    pub cited_passage_ids: Vec<String>,
    pub invalid_passage_ids: Vec<String>,
    pub status: CitationStatus,
    pub rendered: String,
}

/// Full strict citation verification report for a draft answer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CitationReport {
    pub sentences: Vec<AttachedSentence>,
    pub rendered_answer: String,
    pub checked_count: usize,
    pub not_checked_count: usize,
    pub rejected_citation_ids: Vec<String>,
}

fn validate_config(cfg: &Bm25Config) -> Result<(), NotebookRetrievalError> {
    if !cfg.k1.is_finite() || cfg.k1 < 0.0 || cfg.k1 > 10.0 {
        return Err(NotebookRetrievalError::InvalidConfig(
            "k1 must be finite in [0.0, 10.0]",
        ));
    }
    if !cfg.b.is_finite() || cfg.b < 0.0 || cfg.b > 1.0 {
        return Err(NotebookRetrievalError::InvalidConfig(
            "b must be finite in [0.0, 1.0]",
        ));
    }
    if !cfg.heading_weight.is_finite() || cfg.heading_weight < 1.0 || cfg.heading_weight > 20.0 {
        return Err(NotebookRetrievalError::InvalidConfig(
            "heading_weight must be finite in [1.0, 20.0]",
        ));
    }
    if cfg.max_passages == 0 || cfg.max_passages > MAX_PROMPT_PASSAGES {
        return Err(NotebookRetrievalError::InvalidConfig(
            "max_passages must be in [1, 6]",
        ));
    }
    Ok(())
}

fn valid_passage_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= MAX_PASSAGE_ID_BYTES
        && id.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'#' | b'.' | b':' | b'/')
        })
}

fn scrub_control_chars(text: &str) -> String {
    text.chars()
        .map(|c| {
            if c.is_control() && c != '\n' && c != '\t' {
                ' '
            } else {
                c
            }
        })
        .collect()
}

fn validate_sections(sections: &[NotebookSection]) -> Result<(), NotebookRetrievalError> {
    if sections.len() > MAX_SECTIONS {
        return Err(NotebookRetrievalError::LimitExceeded(
            "sections exceeds MAX_SECTIONS",
        ));
    }
    let mut seen_ids = BTreeSet::new();
    for s in sections {
        if !valid_passage_id(&s.passage_id) {
            return Err(NotebookRetrievalError::InvalidPassageId);
        }
        if !seen_ids.insert(s.passage_id.as_str()) {
            return Err(NotebookRetrievalError::InvalidPassageId);
        }
        if s.heading.len() > MAX_TEXT_BYTES
            || s.body.len() > MAX_TEXT_BYTES
            || s.source_name.len() > MAX_TEXT_BYTES
        {
            return Err(NotebookRetrievalError::LimitExceeded(
                "section field exceeds MAX_TEXT_BYTES",
            ));
        }
    }
    Ok(())
}

/// Tokenizes text into lowercase alphanumeric terms, dropping common English
/// stopwords when non-stopword terms exist.
pub fn tokenize_terms(text: &str) -> Vec<String> {
    let mut raw = Vec::new();
    let mut current = String::new();
    for ch in text.chars() {
        if ch.is_alphanumeric() {
            for lc in ch.to_lowercase() {
                current.push(lc);
            }
        } else if !current.is_empty() {
            raw.push(std::mem::take(&mut current));
        }
    }
    if !current.is_empty() {
        raw.push(current);
    }
    let filtered: Vec<String> = raw
        .iter()
        .filter(|t| !STOPWORDS.contains(&t.as_str()))
        .cloned()
        .collect();
    if filtered.is_empty() {
        raw
    } else {
        filtered
    }
}

fn query_terms(query: &str) -> Result<Vec<String>, NotebookRetrievalError> {
    if query.len() > MAX_QUERY_BYTES {
        return Err(NotebookRetrievalError::QueryTooLong);
    }
    let terms = tokenize_terms(query);
    if terms.is_empty() {
        return Err(NotebookRetrievalError::EmptyQuery);
    }
    let mut unique = Vec::new();
    let mut seen = BTreeSet::new();
    for t in terms {
        if seen.insert(t.clone()) {
            unique.push(t);
        }
    }
    Ok(unique)
}

fn term_counts(terms: &[String]) -> BTreeMap<&str, usize> {
    let mut counts = BTreeMap::new();
    for t in terms {
        *counts.entry(t.as_str()).or_insert(0) += 1;
    }
    counts
}

fn bm25_idf(doc_count: usize, df: usize) -> f64 {
    let n = doc_count as f64;
    let d = df as f64;
    (((n - d + 0.5) / (d + 0.5)) + 1.0).ln()
}

fn is_abbreviation(segment: &str) -> bool {
    let lower = segment.trim_end().to_ascii_lowercase();
    const ABBREVS: &[&str] = &[
        "dr.", "mr.", "mrs.", "ms.", "prof.", "e.g.", "i.e.", "vs.", "etc.", "fig.", "no.", "sec.",
    ];
    ABBREVS.iter().any(|a| lower.ends_with(a))
}

/// Deterministically splits text into bounded sentences, keeping common
/// abbreviations and decimal numbers intact.
pub fn split_sentences(text: &str, max_sentences: usize) -> Vec<String> {
    let cleaned = scrub_control_chars(text);
    let mut out = Vec::new();
    for line in cleaned.lines() {
        let trimmed_line = line.trim();
        if trimmed_line.is_empty() {
            continue;
        }
        let chars: Vec<char> = trimmed_line.chars().collect();
        let mut start = 0usize;
        let mut i = 0usize;
        while i < chars.len() {
            let ch = chars[i];
            let ends_sentence = if matches!(ch, '.' | '!' | '?') {
                let next_is_boundary = i + 1 == chars.len() || chars[i + 1].is_whitespace();
                let is_decimal = ch == '.'
                    && i > 0
                    && i + 1 < chars.len()
                    && chars[i - 1].is_ascii_digit()
                    && chars[i + 1].is_ascii_digit();
                if next_is_boundary && !is_decimal {
                    let candidate: String = chars[start..=i].iter().collect();
                    !is_abbreviation(&candidate)
                } else {
                    false
                }
            } else {
                false
            };

            if ends_sentence {
                let s: String = chars[start..=i].iter().collect();
                let s = s.trim();
                if !s.is_empty() {
                    out.push(s.to_string());
                    if out.len() >= max_sentences {
                        return out;
                    }
                }
                start = i + 1;
                while start < chars.len() && chars[start].is_whitespace() {
                    start += 1;
                }
                i = start;
                continue;
            }
            i += 1;
        }
        if start < chars.len() {
            let tail: String = chars[start..].iter().collect();
            let tail = tail.trim();
            if !tail.is_empty() {
                out.push(tail.to_string());
                if out.len() >= max_sentences {
                    return out;
                }
            }
        }
    }
    out
}

/// Ranks notebook sections using heading-weighted BM25F-style scoring and
/// truncates to `cfg.max_passages` (`<= MAX_PROMPT_PASSAGES`).
pub fn rank_sections(
    query: &str,
    sections: &[NotebookSection],
    cfg: &Bm25Config,
) -> Result<Vec<RankedSection>, NotebookRetrievalError> {
    validate_config(cfg)?;
    let q_terms = query_terms(query)?;
    validate_sections(sections)?;
    if sections.is_empty() {
        return Ok(Vec::new());
    }

    struct IndexedSection {
        heading_tokens: Vec<String>,
        body_tokens: Vec<String>,
    }

    let indexed: Vec<IndexedSection> = sections
        .iter()
        .map(|s| IndexedSection {
            heading_tokens: tokenize_terms(&s.heading),
            body_tokens: tokenize_terms(&s.body),
        })
        .collect();

    let total_weighted_len: f64 = indexed
        .iter()
        .map(|d| cfg.heading_weight * d.heading_tokens.len() as f64 + d.body_tokens.len() as f64)
        .sum();
    let avg_dl = (total_weighted_len / indexed.len() as f64).max(1.0);

    let mut df: BTreeMap<&str, usize> = BTreeMap::new();
    for term in &q_terms {
        let count = indexed
            .iter()
            .filter(|d| d.heading_tokens.contains(term) || d.body_tokens.contains(term))
            .count();
        df.insert(term.as_str(), count);
    }

    let mut ranked = Vec::new();
    for (section, doc) in sections.iter().zip(indexed.iter()) {
        let h_counts = term_counts(&doc.heading_tokens);
        let b_counts = term_counts(&doc.body_tokens);
        let dl =
            cfg.heading_weight * doc.heading_tokens.len() as f64 + doc.body_tokens.len() as f64;
        let norm = 1.0 - cfg.b + cfg.b * (dl / avg_dl);

        let mut score = 0.0;
        let mut heading_hits = 0usize;
        let mut body_hits = 0usize;
        for term in &q_terms {
            let h_tf = *h_counts.get(term.as_str()).unwrap_or(&0);
            let b_tf = *b_counts.get(term.as_str()).unwrap_or(&0);
            if h_tf > 0 {
                heading_hits += 1;
            }
            if b_tf > 0 {
                body_hits += 1;
            }
            let weighted_tf = cfg.heading_weight * h_tf as f64 + b_tf as f64;
            if weighted_tf > 0.0 {
                let idf = bm25_idf(indexed.len(), *df.get(term.as_str()).unwrap_or(&0));
                score += idf * (weighted_tf * (cfg.k1 + 1.0)) / (weighted_tf + cfg.k1 * norm);
            }
        }
        if score > 0.0 {
            ranked.push(RankedSection {
                passage_id: section.passage_id.clone(),
                source_name: scrub_control_chars(&section.source_name),
                heading: scrub_control_chars(&section.heading),
                score,
                heading_hits,
                body_hits,
            });
        }
    }

    ranked.sort_by(|a, b| {
        b.score
            .total_cmp(&a.score)
            .then_with(|| b.heading_hits.cmp(&a.heading_hits))
            .then_with(|| a.passage_id.cmp(&b.passage_id))
    });
    ranked.truncate(cfg.max_passages);
    Ok(ranked)
}

/// Performs sentence-level BM25 fact lookup across `sections`, capping the
/// returned sentences to at most `cfg.max_passages` (`<= 6`) distinct passages.
pub fn lookup_fact_sentences(
    query: &str,
    sections: &[NotebookSection],
    cfg: &Bm25Config,
) -> Result<Vec<RankedSentence>, NotebookRetrievalError> {
    validate_config(cfg)?;
    let q_terms = query_terms(query)?;
    validate_sections(sections)?;
    if sections.is_empty() {
        return Ok(Vec::new());
    }

    struct SentenceDoc<'a> {
        passage_id: &'a str,
        sentence_index: usize,
        text: String,
        tokens: Vec<String>,
        from_heading: bool,
    }

    let mut docs = Vec::new();
    for section in sections {
        let mut idx = 0usize;
        let heading = scrub_control_chars(section.heading.trim());
        if !heading.is_empty() {
            let tokens = tokenize_terms(&heading);
            if !tokens.is_empty() {
                if docs.len() >= MAX_TOTAL_SENTENCES {
                    return Err(NotebookRetrievalError::LimitExceeded(
                        "total sentences exceeds MAX_TOTAL_SENTENCES",
                    ));
                }
                docs.push(SentenceDoc {
                    passage_id: &section.passage_id,
                    sentence_index: idx,
                    text: heading,
                    tokens,
                    from_heading: true,
                });
                idx += 1;
            }
        }
        for sentence in split_sentences(&section.body, MAX_SENTENCES_PER_SECTION) {
            let tokens = tokenize_terms(&sentence);
            if tokens.is_empty() {
                continue;
            }
            if docs.len() >= MAX_TOTAL_SENTENCES {
                return Err(NotebookRetrievalError::LimitExceeded(
                    "total sentences exceeds MAX_TOTAL_SENTENCES",
                ));
            }
            docs.push(SentenceDoc {
                passage_id: &section.passage_id,
                sentence_index: idx,
                text: sentence,
                tokens,
                from_heading: false,
            });
            idx += 1;
        }
    }
    if docs.is_empty() {
        return Ok(Vec::new());
    }

    let avg_dl =
        (docs.iter().map(|d| d.tokens.len()).sum::<usize>() as f64 / docs.len() as f64).max(1.0);
    let mut df: BTreeMap<&str, usize> = BTreeMap::new();
    for term in &q_terms {
        let count = docs.iter().filter(|d| d.tokens.contains(term)).count();
        df.insert(term.as_str(), count);
    }

    let mut scored = Vec::new();
    for doc in &docs {
        let counts = term_counts(&doc.tokens);
        let norm = 1.0 - cfg.b + cfg.b * (doc.tokens.len() as f64 / avg_dl);
        let boost = if doc.from_heading {
            cfg.heading_weight.sqrt()
        } else {
            1.0
        };
        let mut score = 0.0;
        for term in &q_terms {
            let tf = *counts.get(term.as_str()).unwrap_or(&0) as f64;
            if tf > 0.0 {
                let idf = bm25_idf(docs.len(), *df.get(term.as_str()).unwrap_or(&0));
                score += idf * (tf * (cfg.k1 + 1.0)) / (tf + cfg.k1 * norm);
            }
        }
        let final_score = score * boost;
        if final_score > 0.0 {
            scored.push(RankedSentence {
                passage_id: doc.passage_id.to_string(),
                sentence_index: doc.sentence_index,
                text: doc.text.clone(),
                score: final_score,
                from_heading: doc.from_heading,
            });
        }
    }

    scored.sort_by(|a, b| {
        b.score
            .total_cmp(&a.score)
            .then_with(|| a.passage_id.cmp(&b.passage_id))
            .then_with(|| a.sentence_index.cmp(&b.sentence_index))
    });

    let mut allowed_passages = BTreeSet::new();
    let mut bounded = Vec::new();
    for sentence in scored {
        if allowed_passages.contains(&sentence.passage_id) {
            bounded.push(sentence);
        } else if allowed_passages.len() < cfg.max_passages {
            allowed_passages.insert(sentence.passage_id.clone());
            bounded.push(sentence);
        }
    }
    Ok(bounded)
}

/// Builds at most `cfg.max_passages` (`<= 6`) shown passages for the prompt,
/// combining heading-weighted ranking with best-matching sentence excerpts.
pub fn build_prompt_budget_passages(
    query: &str,
    sections: &[NotebookSection],
    cfg: &Bm25Config,
) -> Result<Vec<ShownPassage>, NotebookRetrievalError> {
    let ranked_sections = rank_sections(query, sections, cfg)?;
    if ranked_sections.is_empty() {
        return Ok(Vec::new());
    }
    let ranked_sentences = lookup_fact_sentences(query, sections, cfg)?;
    let by_id: BTreeMap<&str, &NotebookSection> = sections
        .iter()
        .map(|s| (s.passage_id.as_str(), s))
        .collect();

    let mut excerpts: BTreeMap<&str, Vec<&RankedSentence>> = BTreeMap::new();
    for s in &ranked_sentences {
        excerpts.entry(s.passage_id.as_str()).or_default().push(s);
    }

    let mut out = Vec::with_capacity(ranked_sections.len());
    for ranked in ranked_sections {
        let Some(orig) = by_id.get(ranked.passage_id.as_str()) else {
            continue;
        };
        let excerpt = match excerpts.get(ranked.passage_id.as_str()) {
            Some(lines) if !lines.is_empty() => {
                let mut body_lines: Vec<&RankedSentence> =
                    lines.iter().copied().filter(|l| !l.from_heading).collect();
                if body_lines.is_empty() {
                    body_lines = lines.clone();
                }
                body_lines.truncate(3);
                body_lines.sort_by_key(|l| l.sentence_index);
                body_lines
                    .into_iter()
                    .map(|l| l.text.as_str())
                    .collect::<Vec<_>>()
                    .join(" ")
            }
            _ => split_sentences(&orig.body, 2).join(" "),
        };
        out.push(ShownPassage {
            passage_id: ranked.passage_id,
            source_name: ranked.source_name,
            heading: ranked.heading,
            excerpt,
        });
    }
    Ok(out)
}

fn extract_bracket_citations(sentence: &str) -> (String, Vec<String>) {
    let mut clean = String::with_capacity(sentence.len());
    let mut ids = Vec::new();
    let chars: Vec<char> = sentence.chars().collect();
    let mut i = 0usize;
    while i < chars.len() {
        if chars[i] == '[' {
            if let Some(rel_close) = chars[i + 1..].iter().position(|&c| c == ']') {
                let close = i + 1 + rel_close;
                let inner: String = chars[i + 1..close].iter().collect();
                let candidates: Vec<&str> = inner
                    .split(',')
                    .map(str::trim)
                    .filter(|part| !part.is_empty())
                    .collect();
                if !candidates.is_empty() && candidates.iter().all(|c| valid_passage_id(c)) {
                    for c in candidates {
                        ids.push(c.to_string());
                    }
                    i = close + 1;
                    continue;
                }
            }
        }
        clean.push(chars[i]);
        i += 1;
    }

    // Collapse extra whitespace before terminal punctuation left by stripped brackets.
    let mut normalized = clean.split_whitespace().collect::<Vec<_>>().join(" ");
    for punct in [".", "!", "?", ",", ";", ":"] {
        let spaced = format!(" {punct}");
        while normalized.contains(&spaced) {
            normalized = normalized.replace(&spaced, punct);
        }
    }
    (normalized.trim().to_string(), ids)
}

/// Validates every sentence of `draft_answer` against `shown_passages`,
/// rejecting citations that do not refer to a shown passage (and optionally
/// checking lexical overlap with the cited passage), and marking uncited
/// sentences with `"not checked"`.
pub fn attach_strict_citations(
    draft_answer: &str,
    shown_passages: &[ShownPassage],
    require_term_overlap: bool,
) -> Result<CitationReport, NotebookRetrievalError> {
    if shown_passages.len() > MAX_PROMPT_PASSAGES {
        return Err(NotebookRetrievalError::LimitExceeded(
            "shown_passages exceeds 6-passage prompt budget",
        ));
    }
    if draft_answer.len() > MAX_TEXT_BYTES {
        return Err(NotebookRetrievalError::LimitExceeded(
            "draft_answer exceeds MAX_TEXT_BYTES",
        ));
    }

    let mut shown_terms: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for p in shown_passages {
        if !valid_passage_id(&p.passage_id) {
            return Err(NotebookRetrievalError::InvalidPassageId);
        }
        let mut combined = String::with_capacity(p.heading.len() + p.excerpt.len() + 1);
        combined.push_str(&p.heading);
        combined.push(' ');
        combined.push_str(&p.excerpt);
        let term_set: BTreeSet<String> = tokenize_terms(&combined).into_iter().collect();
        shown_terms.insert(p.passage_id.clone(), term_set);
    }

    let raw_sentences = split_sentences(draft_answer, MAX_ANSWER_SENTENCES + 1);
    if raw_sentences.len() > MAX_ANSWER_SENTENCES {
        return Err(NotebookRetrievalError::LimitExceeded(
            "draft_answer exceeds MAX_ANSWER_SENTENCES",
        ));
    }

    let mut attached = Vec::with_capacity(raw_sentences.len());
    let mut rejected_global = BTreeSet::new();
    let mut checked_count = 0usize;
    let mut not_checked_count = 0usize;

    for raw in raw_sentences {
        let (clean_text, parsed_ids) = extract_bracket_citations(&raw);
        if clean_text.is_empty() {
            continue;
        }
        let sentence_terms: BTreeSet<String> = tokenize_terms(&clean_text).into_iter().collect();
        let mut accepted = BTreeSet::new();
        let mut invalid = BTreeSet::new();

        for id in parsed_ids {
            match shown_terms.get(&id) {
                None => {
                    invalid.insert(id.clone());
                    rejected_global.insert(id);
                }
                Some(p_terms) => {
                    let supported = !require_term_overlap
                        || (!sentence_terms.is_empty()
                            && sentence_terms.iter().any(|t| p_terms.contains(t)));
                    if supported {
                        accepted.insert(id);
                    } else {
                        invalid.insert(id.clone());
                        rejected_global.insert(id);
                    }
                }
            }
        }

        let cited_passage_ids: Vec<String> = accepted.into_iter().collect();
        let invalid_passage_ids: Vec<String> = invalid.into_iter().collect();
        let (status, rendered) = if cited_passage_ids.is_empty() {
            not_checked_count += 1;
            let already_marked = clean_text.to_ascii_lowercase().contains(NOT_CHECKED_MARKER);
            let rendered = if already_marked {
                clean_text.clone()
            } else {
                format!("{clean_text} ({NOT_CHECKED_MARKER})")
            };
            (CitationStatus::NotChecked, rendered)
        } else {
            checked_count += 1;
            let badges = cited_passage_ids
                .iter()
                .map(|id| format!("[{id}]"))
                .collect::<Vec<_>>()
                .join(" ");
            (CitationStatus::Checked, format!("{clean_text} {badges}"))
        };

        attached.push(AttachedSentence {
            text: clean_text,
            cited_passage_ids,
            invalid_passage_ids,
            status,
            rendered,
        });
    }

    let rendered_answer = attached
        .iter()
        .map(|s| s.rendered.as_str())
        .collect::<Vec<_>>()
        .join(" ");

    Ok(CitationReport {
        sentences: attached,
        rendered_answer,
        checked_count,
        not_checked_count,
        rejected_citation_ids: rejected_global.into_iter().collect(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_sections() -> Vec<NotebookSection> {
        vec![
            NotebookSection {
                passage_id: "manual#sec-1".into(),
                source_name: "manual.md".into(),
                heading: "Overview".into(),
                body: "General introduction covering deployment setup and cache warmup across nodes."
                    .into(),
            },
            NotebookSection {
                passage_id: "manual#sec-2".into(),
                source_name: "manual.md".into(),
                heading: "Quorum Timeout Policy".into(),
                body: "The default timeout is 30 seconds. Retries back off exponentially up to 3 attempts."
                    .into(),
            },
            NotebookSection {
                passage_id: "notes#sec-3".into(),
                source_name: "notes.md".into(),
                heading: "Storage Layout".into(),
                body: "Cold vectors reside on NVMe SSDs. Active quorum state stays pinned in RAM."
                    .into(),
            },
        ]
    }

    #[test]
    fn heading_weight_boosts_matching_heading_section() {
        let sections = sample_sections();
        let cfg = Bm25Config::default();
        let ranked = rank_sections("quorum timeout", &sections, &cfg).unwrap();
        assert_eq!(ranked[0].passage_id, "manual#sec-2");
        assert!(ranked[0].heading_hits >= 2);
        assert!(ranked[0].score > ranked.get(1).map_or(0.0, |r| r.score));
    }

    #[test]
    fn sentence_lookup_respects_six_passage_budget() {
        let sections: Vec<NotebookSection> = (1..=10)
            .map(|i| NotebookSection {
                passage_id: format!("doc#p-{i}"),
                source_name: "doc.md".into(),
                heading: format!("Section {i}"),
                body: format!(
                    "Latency limit is {i} ms. Another latency limit note mentions {i} ms again."
                ),
            })
            .collect();
        let cfg = Bm25Config::default();
        let hits = lookup_fact_sentences("latency limit", &sections, &cfg).unwrap();
        let distinct: BTreeSet<&str> = hits.iter().map(|h| h.passage_id.as_str()).collect();
        assert!(!hits.is_empty());
        assert!(distinct.len() <= MAX_PROMPT_PASSAGES);

        let shown = build_prompt_budget_passages("latency limit", &sections, &cfg).unwrap();
        assert_eq!(shown.len(), MAX_PROMPT_PASSAGES);
    }

    #[test]
    fn rejects_config_exceeding_six_passages() {
        let cfg = Bm25Config {
            max_passages: 7,
            ..Bm25Config::default()
        };
        assert_eq!(
            rank_sections("timeout", &sample_sections(), &cfg),
            Err(NotebookRetrievalError::InvalidConfig(
                "max_passages must be in [1, 6]"
            ))
        );
    }

    #[test]
    fn strict_citation_attacher_strips_unshown_and_marks_not_checked() {
        let shown = vec![ShownPassage {
            passage_id: "manual#sec-2".into(),
            source_name: "manual.md".into(),
            heading: "Quorum Timeout Policy".into(),
            excerpt: "The default timeout is 30 seconds.".into(),
        }];
        let draft = "The default timeout is 30 seconds [manual#sec-2]. \
                     Billing resets monthly [ghost#99]. \
                     Failover happens instantly.";
        let report = attach_strict_citations(draft, &shown, true).unwrap();
        assert_eq!(report.checked_count, 1);
        assert_eq!(report.not_checked_count, 2);
        assert_eq!(report.rejected_citation_ids, vec!["ghost#99".to_string()]);
        assert_eq!(report.sentences[0].status, CitationStatus::Checked);
        assert_eq!(
            report.sentences[0].cited_passage_ids,
            vec!["manual#sec-2".to_string()]
        );
        assert_eq!(report.sentences[1].status, CitationStatus::NotChecked);
        assert!(!report.rendered_answer.contains("ghost#99"));
        assert!(report.sentences[1].rendered.contains(NOT_CHECKED_MARKER));
        assert!(report.sentences[2].rendered.contains(NOT_CHECKED_MARKER));
    }

    #[test]
    fn strict_citation_overlap_rejects_unrelated_shown_passage() {
        let shown = vec![ShownPassage {
            passage_id: "notes#sec-3".into(),
            source_name: "notes.md".into(),
            heading: "Storage Layout".into(),
            excerpt: "Cold vectors reside on NVMe SSDs.".into(),
        }];
        let draft = "PostgreSQL handles invoices cleanly [notes#sec-3].";
        let report = attach_strict_citations(draft, &shown, true).unwrap();
        assert_eq!(report.checked_count, 0);
        assert_eq!(report.not_checked_count, 1);
        assert_eq!(
            report.rejected_citation_ids,
            vec!["notes#sec-3".to_string()]
        );
        assert!(report.rendered_answer.contains(NOT_CHECKED_MARKER));
    }

    #[test]
    fn splitter_preserves_decimals_and_abbreviations() {
        let text = "Use e.g. 3.14 seconds as baseline. Next sentence ends cleanly!";
        let parts = split_sentences(text, 10);
        assert_eq!(parts.len(), 2);
        assert!(parts[0].contains("3.14"));
        assert!(parts[0].contains("e.g."));
    }
}
