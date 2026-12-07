//! File: crates/nexus-catdb/src/text.rs
//!
//! Purpose: the catdb tokenizer. Turns passages and prompts into lowercase word tokens that are
//! counted per category (routing) and quoted into FTS5 queries (context search).
//!
//! Inputs: untrusted text (prompts, research pages, taught passages).
//! Outputs: tokens made only of Unicode alphanumeric characters, 2..=32 characters long.
//!
//! Security controls:
//! - CWE-74 / CWE-89: a token never contains a quote, operator or space, so wrapping it in double
//!   quotes makes a safe FTS5 string literal; values are still bound as SQL parameters.
//! - CWE-400: the number of tokens taken from one text is capped ([`MAX_TOKENS_PER_TEXT`]).
//!
//! Dependencies: std only.

use std::collections::BTreeMap;

/// Longest token kept; longer runs are usually hashes or base64 and only bloat the vocabulary.
pub const MAX_TOKEN_CHARS: usize = 32;
/// Most tokens read from one text (CWE-400). A 256 KiB passage has far fewer.
pub const MAX_TOKENS_PER_TEXT: usize = 60_000;

/// Very common English words that carry no category signal. Kept short on purpose: the router
/// is count based, so rare words decide, and an over-long list would drop real signal.
const STOPWORDS: &[&str] = &[
    "a", "an", "and", "are", "as", "at", "be", "but", "by", "can", "do", "for", "from", "has",
    "have", "how", "i", "if", "in", "is", "it", "its", "me", "my", "of", "on", "or", "so", "than",
    "that", "the", "their", "them", "then", "there", "these", "they", "this", "to", "was", "we",
    "were", "what", "when", "which", "who", "why", "will", "with", "you", "your",
];

/// Splits `text` into lowercase alphanumeric tokens.
///
/// * `text`: any UTF-8 text (untrusted).
/// * Returns tokens in order of appearance (duplicates kept), at most [`MAX_TOKENS_PER_TEXT`].
///
/// Security: output tokens contain only `char::is_alphanumeric` characters (allow-list, CWE-20),
/// which is what makes [`fts_query`] safe.
pub fn tokenize(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut cur_chars = 0usize;
    let mut too_long = false;
    let flush =
        |cur: &mut String, cur_chars: &mut usize, too_long: &mut bool, out: &mut Vec<String>| {
            if !*too_long && *cur_chars >= 2 && !STOPWORDS.contains(&cur.as_str()) {
                out.push(std::mem::take(cur));
            } else {
                cur.clear();
            }
            *cur_chars = 0;
            *too_long = false;
        };
    for ch in text.chars() {
        if out.len() >= MAX_TOKENS_PER_TEXT {
            return out;
        }
        if ch.is_alphanumeric() {
            if cur_chars >= MAX_TOKEN_CHARS {
                too_long = true;
                continue;
            }
            for lc in ch.to_lowercase() {
                // SECURITY: lowercase forms of some characters are not alphanumeric; drop them so
                // the allow-list holds for every output character (CWE-20).
                if lc.is_alphanumeric() {
                    cur.push(lc);
                }
            }
            cur_chars += 1;
        } else if cur_chars > 0 || too_long {
            flush(&mut cur, &mut cur_chars, &mut too_long, &mut out);
        }
    }
    if (cur_chars > 0 || too_long) && out.len() < MAX_TOKENS_PER_TEXT {
        flush(&mut cur, &mut cur_chars, &mut too_long, &mut out);
    }
    out
}

/// Counts tokens: token -> occurrences (sorted map, so stored JSON is deterministic).
pub fn counts(tokens: &[String]) -> BTreeMap<String, u32> {
    let mut m = BTreeMap::new();
    for t in tokens {
        let c = m.entry(t.clone()).or_insert(0u32);
        *c = c.saturating_add(1);
    }
    m
}

/// The `limit` most frequent tokens of a count map (ties broken by token), for queries.
pub fn top_tokens(counts: &BTreeMap<String, u32>, limit: usize) -> Vec<(String, u32)> {
    let mut v: Vec<(String, u32)> = counts.iter().map(|(t, c)| (t.clone(), *c)).collect();
    v.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    v.truncate(limit);
    v
}

/// Builds an FTS5 MATCH expression `"t1" OR "t2" ...` from tokens.
///
/// Security: callers pass only tokens from [`tokenize`] (alphanumeric only), so no token can close
/// the quote or inject FTS5 operators (CWE-74); the expression is then bound as a parameter (CWE-89).
/// Tokens that fail the check anyway are skipped (defence in depth).
pub fn fts_query(tokens: &[String]) -> Option<String> {
    let parts: Vec<String> = tokens
        .iter()
        .filter(|t| !t.is_empty() && t.chars().all(char::is_alphanumeric))
        .map(|t| format!("\"{t}\""))
        .collect();
    if parts.is_empty() {
        None
    } else {
        Some(parts.join(" OR "))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tokens_are_lowercase_alnum_without_stopwords() {
        let t = tokenize("The SCSI drive won't boot; \"quoted\" OR NEAR(x) Ünïcode 42");
        assert_eq!(
            t,
            vec![
                "scsi",
                "drive",
                "won",
                "boot",
                "quoted",
                "near",
                "ünïcode",
                "42"
            ]
        );
        assert!(t.iter().all(|x| x.chars().all(char::is_alphanumeric)));
    }

    #[test]
    fn long_runs_are_dropped_and_count_capped() {
        let long = "x".repeat(100);
        assert!(tokenize(&long).is_empty());
        let many = "ab ".repeat(MAX_TOKENS_PER_TEXT + 10);
        assert_eq!(tokenize(&many).len(), MAX_TOKENS_PER_TEXT);
    }

    #[test]
    fn fts_query_quotes_every_token() {
        let q = fts_query(&["orbit".into(), "nasa".into(), "bad\"x".into()]).unwrap();
        assert_eq!(q, "\"orbit\" OR \"nasa\"");
        assert!(fts_query(&[]).is_none());
    }
}
