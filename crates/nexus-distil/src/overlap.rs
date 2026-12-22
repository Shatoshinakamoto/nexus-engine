// =============================================================================
// File: crates/nexus-distil/src/overlap.rs
// Purpose: finds training text that repeats benchmark items (plan section 3.6, row DST-6). A student that has seen
//          the test scores well and proves nothing, so any hit refuses the data set.
// Inputs / trust boundaries: benchmark items and training prompts (UNTRUSTED text). Only hashes are kept and only
//          row numbers are reported, never the text (CWE-532).
// Security controls: CWE-345 (test leakage would forge a better score), CWE-400 (caps on items, text size and hash
//          count), NIST SI-10. SHA-256 (FIPS 180-4) cut to 128 bits.
// Dependencies: sha2, serde_json.
// =============================================================================

//! Benchmark leakage check.

use std::collections::{BTreeMap, HashSet};

use serde_json::Value;
use sha2::{Digest, Sha256};

/// Words in a row that count as copied (the 13-gram rule used for GPT-3 and later contamination checks).
pub const RUN_WORDS: usize = 13;
/// Items shorter than this only match as a whole text; "yes or no" inside a prompt means nothing.
const MIN_WORDS: usize = 5;
/// Largest single text.
pub const MAX_TEXT: usize = 1 << 20;
/// Most fingerprints kept (16 bytes each).
const MAX_PRINTS: usize = 20_000_000;

type Print = [u8; 16];

/// Lowercase words without punctuation. Scripts written without spaces are split into characters.
fn words(text: &str) -> Vec<String> {
    let spaceless = |c: char| matches!(c, '\u{0e00}'..='\u{0eff}' | '\u{3040}'..='\u{30ff}' | '\u{3400}'..='\u{9fff}' | '\u{f900}'..='\u{faff}');
    let mut out = Vec::new();
    let mut cur = String::new();
    for c in text.chars() {
        if c.is_alphanumeric() && !spaceless(c) {
            cur.extend(c.to_lowercase());
            continue;
        }
        if !cur.is_empty() {
            out.push(std::mem::take(&mut cur));
        }
        if spaceless(c) {
            out.push(c.to_string());
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

fn print(run: &[String]) -> Print {
    let mut h = Sha256::new();
    for w in run {
        h.update(w.as_bytes());
        // Words are alphanumeric, so a space cannot appear inside one: "ab c" and "a bc" stay different.
        h.update(b" ");
    }
    let mut p = [0; 16];
    p.copy_from_slice(&h.finalize()[..16]);
    p
}

/// Fingerprints of benchmark items.
#[derive(Default)]
pub struct Items {
    whole: HashSet<Print>,
    /// Run length -> runs of that length. Items of 5 to 12 words are kept as one run of their own length.
    runs: BTreeMap<usize, HashSet<Print>>,
    count: usize,
}

impl Items {
    /// Adds one benchmark item.
    ///
    /// # Errors
    /// `text_too_large`, `too_many_items`.
    pub fn add(&mut self, text: &str) -> Result<(), String> {
        // SECURITY: bounded work and memory per item and in total (CWE-400).
        if text.len() > MAX_TEXT {
            return Err("text_too_large".into());
        }
        let w = words(text);
        self.count += 1 + w.len();
        if self.count > MAX_PRINTS {
            return Err("too_many_items".into());
        }
        if w.is_empty() {
            return Ok(());
        }
        self.whole.insert(print(&w));
        if w.len() >= MIN_WORDS {
            let n = w.len().min(RUN_WORDS);
            self.runs
                .entry(n)
                .or_default()
                .extend(w.windows(n).map(print));
        }
        Ok(())
    }

    /// Whether `text` as a whole equals an item. For texts that share a fixed instruction, where word runs say nothing.
    ///
    /// # Errors
    /// `text_too_large`.
    pub fn same(&self, text: &str) -> Result<bool, String> {
        if text.len() > MAX_TEXT {
            return Err("text_too_large".into());
        }
        let w = words(text);
        Ok(!w.is_empty() && self.whole.contains(&print(&w)))
    }

    /// Whether `text` repeats an item.
    ///
    /// # Errors
    /// `text_too_large`.
    pub fn hit(&self, text: &str) -> Result<bool, String> {
        if text.len() > MAX_TEXT {
            return Err("text_too_large".into());
        }
        let w = words(text);
        Ok(!w.is_empty()
            && (self.whole.contains(&print(&w))
                || self
                    .runs
                    .iter()
                    .any(|(&n, set)| w.windows(n).any(|r| set.contains(&print(r))))))
    }
}

/// The question text of a JSONL row: a plain string, the usual fields, or the user turns of a chat.
fn question(v: &Value) -> Vec<&str> {
    const FIELDS: &[&str] = &[
        "prompt",
        "question",
        "problem",
        "instruction",
        "input",
        "text",
    ];
    if let Some(s) = v.as_str() {
        return vec![s];
    }
    let mut out: Vec<&str> = FIELDS.iter().filter_map(|f| v[*f].as_str()).collect();
    if let Some(m) = v["messages"].as_array() {
        out.extend(
            m.iter()
                .filter(|t| t["role"] == "user")
                .filter_map(|t| t["content"].as_str()),
        );
    }
    out
}

/// Line number (from 1) and question text of every row of a JSONL file, benchmark items and training rows alike.
///
/// # Errors
/// `bad_jsonl`, `row_without_question`, `no_rows`.
pub fn read_questions(jsonl: &str) -> Result<Vec<(usize, String)>, String> {
    let mut out = Vec::new();
    for (i, line) in jsonl.lines().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        let v: Value = serde_json::from_str(line).map_err(|_| "bad_jsonl")?;
        let q = question(&v);
        // SECURITY: a row that cannot be checked must not look clean (fail closed, CWE-636).
        if q.is_empty() {
            return Err("row_without_question".into());
        }
        out.extend(q.into_iter().map(|s| (i + 1, s.to_string())));
    }
    if out.is_empty() {
        return Err("no_rows".into());
    }
    Ok(out)
}

/// Numbers (from 0) of the training rows that repeat a benchmark item.
///
/// # Errors
/// As [`Items::add`] and [`Items::hit`].
pub fn overlapping<'a>(
    items: &Items,
    rows: impl IntoIterator<Item = &'a str>,
) -> Result<Vec<usize>, String> {
    let mut out = Vec::new();
    for (i, r) in rows.into_iter().enumerate() {
        if items.hit(r)? {
            out.push(i);
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn items(list: &[&str]) -> Items {
        let mut i = Items::default();
        for t in list {
            i.add(t).unwrap();
        }
        i
    }

    const LONG: &str = "Natalia sold clips to 48 of her friends in April, and then she sold half as many clips in May.";

    #[test]
    fn copies_are_found_despite_case_punctuation_and_wrapping() {
        let i = items(&[LONG, "How many legs do six spiders have?"]);
        for t in [
            LONG.to_uppercase(),
            LONG.replace(' ', "\n  "),
            format!("Please solve this. {LONG} Think step by step."),
            "Q: how many legs do SIX spiders have -- answer:".to_string(),
        ] {
            assert!(i.hit(&t).unwrap(), "{t}");
        }
        assert!(i.same(&LONG.to_uppercase()).unwrap());
        assert!(!i.same(&format!("Please solve this. {LONG}")).unwrap());
    }

    #[test]
    fn similar_topics_are_not_copies() {
        let i = items(&[LONG, "yes", "What is it?"]);
        for t in [
            "Natalia sold clips to 48 of her friends in April. How many in June?",
            "yes or no",
            "What is it? A question about boats.",
            "",
        ] {
            assert!(!i.hit(t).unwrap(), "{t}");
        }
        // A short item still matches as a whole.
        assert!(i.hit("YES!").unwrap());
    }

    #[test]
    fn word_borders_count() {
        let i = items(&["ab cd ef gh ij"]);
        assert!(!i.hit("a bcd ef gh ij").unwrap());
    }

    #[test]
    fn languages_without_spaces_are_checked() {
        let i = items(&["一个农民有十二只羊和五只鸡他卖掉了三只羊"]);
        assert!(i
            .hit("请回答:一个农民有十二只羊和五只鸡他卖掉了三只羊。")
            .unwrap());
        assert!(!i.hit("一个渔夫有两条船").unwrap());
    }

    #[test]
    fn questions_come_from_the_usual_shapes_or_the_file_is_refused() {
        let q = read_questions(concat!(
            "\"plain\"\n\n",
            "{\"question\":\"a\",\"answer\":\"b\"}\n",
            "{\"messages\":[{\"role\":\"system\",\"content\":\"s\"},{\"role\":\"user\",\"content\":\"u\"}]}\n"
        ))
        .unwrap();
        let want = [(1, "plain"), (3, "a"), (4, "u")].map(|(n, s)| (n, s.to_string()));
        assert_eq!(q, want);
        for (text, code) in [
            ("{\"answer\":\"b\"}", "row_without_question"),
            ("{", "bad_jsonl"),
            ("\n", "no_rows"),
        ] {
            assert_eq!(read_questions(text).unwrap_err(), code);
        }
    }

    #[test]
    fn rows_are_reported_by_number_and_size_is_capped() {
        let i = items(&[LONG]);
        assert_eq!(overlapping(&i, ["a", LONG, "b", LONG]), Ok(vec![1, 3]));
        let big = "a ".repeat(MAX_TEXT);
        assert!(i.hit(&big).is_err());
        assert!(Items::default().add(&big).is_err());
    }
}
