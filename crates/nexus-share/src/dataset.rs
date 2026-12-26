// =============================================================================
// File: crates/nexus-share/src/dataset.rs
// Purpose: the `dataset` package kind (plan row CSH-26, decision CSH-D7 "later, off by default"): training or eval
//          data as JSONL, CSV or TSV plus a datasheet README. The kind stays refused (`kind_not_enabled`) unless the
//          person turns it on with `NEXUS_SHARE_DATASETS=on` or `nexus-runtime serve --share-datasets`, on the
//          publishing side AND on the installing side.
// Inputs / trust boundaries: data files inside a package content folder (UNTRUSTED: a publisher's staging copy,
//          or content that arrived from peers and is being installed).
// Outputs: a strict `compat` block (format, file and row counts, PII scan rule-set id) for the manifest; install
//          re-derives it and must get the same block.
// Security controls:
//   - CWE-359 / CWE-200 / NIST PT-2, SI-12: every line is scanned for personal data that the shared redaction does
//     not remove (phone numbers, US social security numbers, payment card numbers with a valid Luhn check, and
//     e-mail addresses the publisher left in). Any hit refuses the package (`dataset_pii:<file>:<line>:<what>`);
//     there is no override, the publisher cleans the data and packs again. The scan is a best-effort screen, not a
//     guarantee that a dataset holds no personal data (names, addresses and free text are not detected).
//   - CWE-20: JSONL lines must be JSON objects, all files strict UTF-8, lines at most 1 MiB (CWE-400), a README
//     datasheet is required, nothing but data files and docs is allowed (no Parquet or other binary yet).
//   - CWE-1333: only the `regex` crate's linear-time engine is used.
//   - Licence: datasets follow the same redistribution rules as models (crate::licence, CSH-22).
// Dependencies: regex (linear-time matching), serde / serde_json (strict compat block).
// =============================================================================

//! The `dataset` kind: switch, content check and PII screen.

use std::io::{BufRead, Read};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::LazyLock;

use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Environment switch that enables the dataset kind (`on`, `1` or `true`); anything else keeps it off.
pub const SWITCH_ENV: &str = "NEXUS_SHARE_DATASETS";
/// Data file extensions accepted for datasets.
pub const DATA_EXT: &[&str] = &["jsonl", "csv", "tsv"];
/// Rule-set id of the PII screen written into the compat block (bump when the rules change).
pub const PII_RULES: &str = "nexus-share-pii-v1";
/// Longest accepted line in a data file.
const MAX_LINE: usize = 1 << 20;

/// The person turned the kind on with an option of the program.
static TURNED_ON: AtomicBool = AtomicBool::new(false);

/// Turns the dataset kind on for this process, as [`SWITCH_ENV`] does. For the option `--share-datasets`; NEXUS Desktop
/// starts the runtime without any `NEXUS_` variable of its own environment.
pub fn turn_on() {
    TURNED_ON.store(true, Ordering::Relaxed);
}

/// True when the person has turned the dataset kind on (decision CSH-D7: off by default).
pub fn enabled() -> bool {
    TURNED_ON.load(Ordering::Relaxed)
        || std::env::var(SWITCH_ENV)
            .map(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "on" | "1" | "true"))
            .unwrap_or(false)
}

/// The manifest `compat` block of a dataset.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DatasetCompat {
    /// `jsonl`, `csv`, `tsv`, or `mixed` when more than one is present.
    pub format: String,
    /// Number of data files.
    pub files: u32,
    /// Data rows (non-empty lines; CSV/TSV header lines included).
    pub rows: u64,
    /// PII screen rule-set the content passed.
    pub pii_scan: String,
}

impl DatasetCompat {
    /// Checks a signed block's shape before it is compared with the derived one.
    ///
    /// # Errors
    /// `bad_compat`.
    pub fn check(&self) -> Result<(), String> {
        let fmt_ok = matches!(self.format.as_str(), "jsonl" | "csv" | "tsv" | "mixed");
        if !fmt_ok || self.files == 0 || self.files > 100_000 || self.pii_scan != PII_RULES {
            return Err("bad_compat".into());
        }
        Ok(())
    }
}

static EMAIL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?-u:\b)[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,253}\.[A-Za-z]{2,24}(?-u:\b)")
        .expect("static pattern")
});
static SSN: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?-u:\b)([0-9]{3})-([0-9]{2})-([0-9]{4})(?-u:\b)").expect("static pattern")
});
static CARD: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?-u:\b)[2-6](?:[ -]?[0-9]){12,18}(?-u:\b)").expect("static pattern")
});
static PHONE: LazyLock<Regex> = LazyLock::new(|| {
    // International (+CC ...) or North American (NNN) NNN-NNNN / NNN-NNN-NNNN with separators.
    Regex::new(
        r"(?:\+[0-9]{1,3}[ .-]?(?:\(?[0-9]{1,4}\)?[ .-]?){2,4}[0-9]{2,4}|(?-u:\b)\(?[2-9][0-9]{2}\)?[ .-][0-9]{3}[ .-][0-9]{4}(?-u:\b))",
    )
    .expect("static pattern")
});

/// Luhn checksum over the digits of `s` (payment card numbers).
fn luhn(s: &str) -> bool {
    let d: Vec<u32> = s.chars().filter_map(|c| c.to_digit(10)).collect();
    if !(13..=19).contains(&d.len()) {
        return false;
    }
    let sum: u32 = d
        .iter()
        .rev()
        .enumerate()
        .map(|(i, &x)| {
            if i % 2 == 1 {
                let y = x * 2;
                if y > 9 {
                    y - 9
                } else {
                    y
                }
            } else {
                x
            }
        })
        .sum();
    sum.is_multiple_of(10)
}

/// Returns what kind of personal data `line` holds, if any (`email`, `ssn`, `card`, `phone`).
///
/// # Security
/// Best-effort screen (CWE-359); a `None` does not prove the line is free of personal data.
pub fn pii_in(line: &str) -> Option<&'static str> {
    if EMAIL.is_match(line) {
        return Some("email");
    }
    for c in SSN.captures_iter(line) {
        // Valid SSA ranges only (area not 000, 666 or 9xx; group and serial not zero) to cut false hits.
        let (a, g, s) = (&c[1], &c[2], &c[3]);
        if a != "000" && a != "666" && !a.starts_with('9') && g != "00" && s != "0000" {
            return Some("ssn");
        }
    }
    if CARD.find_iter(line).any(|m| luhn(m.as_str())) {
        return Some("card");
    }
    for m in PHONE.find_iter(line) {
        let n = m.as_str().chars().filter(char::is_ascii_digit).count();
        if (10..=15).contains(&n) {
            return Some("phone");
        }
    }
    None
}

fn ext(rel: &str) -> String {
    rel.rsplit_once('.')
        .map(|(_, e)| e.to_ascii_lowercase())
        .unwrap_or_default()
}

/// Checks the files of a dataset package and returns its compat block.
///
/// `files` are (relative path, absolute path) pairs from [`crate::kinds::list_files`]; `is_doc` says which are
/// docs (README, LICENSE, ...).
///
/// # Errors
/// `no_datasheet` (no `README.md`), `no_data_file`, `file_not_allowed:<path>`, `not_utf8:<path>`,
/// `dataset_line_too_long:<path>:<line>`, `bad_jsonl:<path>:<line>`, `dataset_pii:<path>:<line>:<what>`,
/// `read_failed`, `encode_failed`.
///
/// # Security
/// Streams each file line by line (bounded memory, CWE-400); refuses personal data (CWE-359) and anything that is
/// not a data file or a doc (CWE-434).
pub fn check_dataset(
    files: &[(String, PathBuf)],
    is_doc: impl Fn(&str) -> bool,
) -> Result<Value, String> {
    if !files.iter().any(|(r, _)| r == "README.md") {
        return Err("no_datasheet".into());
    }
    let mut formats: Vec<String> = Vec::new();
    let mut n_files = 0u32;
    let mut rows = 0u64;
    for (rel, p) in files {
        let e = ext(rel);
        let safe = crate::unixfs::sanitize(rel);
        if !DATA_EXT.contains(&e.as_str()) {
            if is_doc(rel) {
                continue;
            }
            return Err(format!("file_not_allowed:{safe}"));
        }
        n_files += 1;
        if !formats.contains(&e) {
            formats.push(e.clone());
        }
        let f = std::fs::File::open(p).map_err(|_| "read_failed")?;
        let mut r = std::io::BufReader::new(f);
        let mut buf = Vec::new();
        let mut line_no = 0u64;
        loop {
            buf.clear();
            // SECURITY: bounded read per line; a longer line is refused rather than buffered (CWE-400).
            let n = (&mut r)
                .take(MAX_LINE as u64 + 1)
                .read_until(b'\n', &mut buf)
                .map_err(|_| "read_failed")?;
            if n == 0 {
                break;
            }
            line_no += 1;
            if buf.len() > MAX_LINE {
                return Err(format!("dataset_line_too_long:{safe}:{line_no}"));
            }
            let line = std::str::from_utf8(&buf).map_err(|_| format!("not_utf8:{safe}"))?;
            let line = line.trim_end_matches(['\n', '\r']);
            if line.trim().is_empty() {
                continue;
            }
            if e == "jsonl" {
                // SECURITY: each record parsed as data only (serde_json, no code paths) (CWE-20, CWE-502).
                let ok = serde_json::from_str::<Value>(line).is_ok_and(|v| v.is_object());
                if !ok {
                    return Err(format!("bad_jsonl:{safe}:{line_no}"));
                }
            }
            // SECURITY: personal data refuses the package; no override (CWE-359, NIST PT-2).
            if let Some(what) = pii_in(line) {
                return Err(format!("dataset_pii:{safe}:{line_no}:{what}"));
            }
            rows += 1;
        }
    }
    if n_files == 0 {
        return Err("no_data_file".into());
    }
    let format = if formats.len() == 1 {
        formats.remove(0)
    } else {
        "mixed".to_string()
    };
    serde_json::to_value(DatasetCompat {
        format,
        files: n_files,
        rows,
        pii_scan: PII_RULES.into(),
    })
    .map_err(|_| "encode_failed".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn doc(r: &str) -> bool {
        r.ends_with(".md") || r == "LICENSE"
    }

    #[test]
    fn pii_screen() {
        assert_eq!(pii_in("mail me at jane.doe@example.org"), Some("email"));
        assert_eq!(pii_in("ssn 123-45-6789"), Some("ssn"));
        assert_eq!(pii_in("not an ssn 000-45-6789 or 900-12-3456"), None);
        assert_eq!(pii_in("card 4111 1111 1111 1111"), Some("card"));
        assert_eq!(pii_in("id 4111111111111112"), None, "Luhn fails");
        assert_eq!(pii_in("call +44 20 7946 0958"), Some("phone"));
        assert_eq!(pii_in("call (415) 555-0132"), Some("phone"));
        assert_eq!(pii_in("date 2026-12-22, score 0.931, n=12345"), None);
        assert_eq!(pii_in("{\"q\": \"What is 2+2?\", \"a\": \"4\"}"), None);
    }

    #[test]
    fn dataset_files() {
        let d = std::env::temp_dir().join(format!("nexus_share_ds_{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        let w = |n: &str, t: &str| {
            std::fs::write(d.join(n), t).unwrap();
            (n.to_string(), d.join(n))
        };
        let readme = w("README.md", "# Data\nA datasheet.\n");
        let jl = w(
            "train.jsonl",
            "{\"q\":\"a\",\"a\":\"b\"}\n\n{\"q\":\"c\",\"a\":\"d\"}\n",
        );
        let csv = w("eval.csv", "q,a\nx,y\n");
        let v = check_dataset(&[readme.clone(), jl.clone()], doc).unwrap();
        let c: DatasetCompat = serde_json::from_value(v).unwrap();
        assert_eq!((c.format.as_str(), c.files, c.rows), ("jsonl", 1, 2));
        c.check().unwrap();
        let v = check_dataset(&[readme.clone(), jl.clone(), csv.clone()], doc).unwrap();
        assert_eq!(v["format"], "mixed");
        assert_eq!(v["rows"], 4);
        assert_eq!(
            check_dataset(std::slice::from_ref(&jl), doc).unwrap_err(),
            "no_datasheet"
        );
        assert_eq!(
            check_dataset(std::slice::from_ref(&readme), doc).unwrap_err(),
            "no_data_file"
        );
        let bad = w("bad.jsonl", "{\"q\":1}\n[1,2]\n");
        assert_eq!(
            check_dataset(&[readme.clone(), bad], doc).unwrap_err(),
            "bad_jsonl:bad.jsonl:2"
        );
        let pii = w("pii.csv", "name,phone\nx,(415) 555-0132\n");
        assert_eq!(
            check_dataset(&[readme.clone(), pii], doc).unwrap_err(),
            "dataset_pii:pii.csv:2:phone"
        );
        let pq = w("x.parquet", "PAR1");
        assert_eq!(
            check_dataset(&[readme.clone(), pq], doc).unwrap_err(),
            "file_not_allowed:x.parquet"
        );
        let long = w(
            "long.jsonl",
            &format!("{{\"a\":\"{}\"}}\n", "x".repeat(MAX_LINE)),
        );
        assert_eq!(
            check_dataset(&[readme, long], doc).unwrap_err(),
            "dataset_line_too_long:long.jsonl:1"
        );
        let _ = std::fs::remove_dir_all(&d);
    }
}
